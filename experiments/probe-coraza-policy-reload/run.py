"""WAF 어댑터 설계(docs/design/waf-adapter.md)가 기대는 Coraza 동작을 로컬 Docker로 확인한다.

1. 이미지 그대로 띄워, 규칙 파일이 바뀐 뒤 어떤 재로드가 새 규칙을 읽는지 본다.
2. 매니페스트와 같은 설정(coraza-run.sh, 관측으로 시작)으로 Juice Shop 앞에 띄우고 요청 세트 v0를 보낸다.
   위험 요청에만 걸린 규칙을 차단으로 올려 다시 보낸 뒤, 없는 규칙 번호를 넣어 보고, 처음 상태로 되돌린다.
3. 없는 규칙 번호가 든 정책이 있는 채로 컨테이너를 새로 시작해 본다.

Docker만 있으면 된다. 저장소 루트에서 실행:
  uv run --project services/agent python experiments/probe-coraza-policy-reload/run.py \
    experiments/probe-coraza-policy-reload/results
"""

import hashlib
import http.client
import importlib.util
import json
import platform
import re
import sys
import tempfile
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]
NETWORK = "dl-exp-policy"
JUICE, CORAZA = "dl-exp-policy-juice", "dl-exp-policy-coraza"
JUICE_PORT, CORAZA_PORT = 18091, 18090
CADDY = ["--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
# 점수를 합산·보고하는 규칙. 요청 내용이 아니라 점수를 보므로 올릴 후보에서 뺀다.
SCORING_RULES = {"949110", "959100", "980170"}
# deploy/overlays/local/coraza.yaml과 같다.
MEMORY_LIMIT = "512m"
ANOMALY_THRESHOLD = "1000000000"
AUDIT_PARTS = "ABFHZ"
BODY_LIMIT = "131072"
UNKNOWN_RULE = 'SecRuleUpdateActionById 999999 "deny,status:403"\n'


def load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclass가 모듈을 찾을 때 쓴다.
    spec.loader.exec_module(module)
    return module


generate = load("generate", ROOT / "waf" / "requests" / "generate.py")
probe = load("probe_waf_log_ingest", ROOT / "experiments" / "probe-waf-log-ingest" / "run.py")
docker = probe.docker


def status_of(method: str, path: str, headers: dict[str, str], body: bytes | None = None) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", CORAZA_PORT, timeout=20)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for name, value in headers.items():
            conn.putheader(name, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def exit_code(*args: str) -> int:
    out = docker("exec", CORAZA, "sh", "-c", f"{' '.join(args)} >/dev/null 2>&1; echo $?")
    return int(out.strip().splitlines()[-1])


def reload_semantics(coraza_image: str) -> list[dict[str, object]]:
    """이미지의 Caddyfile에 /blocked를 막는 규칙 하나를 넣고 본다. 403이면 규칙이 있고 502면 없다(뒤에 앱이 없다)."""
    rule = 'SecRule REQUEST_URI \\"@beginsWith /blocked\\" \\"id:10001,phase:1,deny,status:403\\"'
    bad = 'SecRule REQUEST_URI \\"@noSuchOperator x\\" \\"id:10001,phase:1,deny\\"'
    conf = "/opt/coraza/config.d/probe.conf"
    start = f"printf '%s\\n' \"{rule}\" > {conf}; exec /entrypoint.sh caddy run {' '.join(CADDY)}"
    docker(
        "run", "-d", "--name", CORAZA, "-p", f"127.0.0.1:{CORAZA_PORT}:8080", "-e", "BACKEND=127.0.0.1:9",
        "--entrypoint", "sh", coraza_image, "-c", start,
    )  # fmt: skip
    headers = {"Host": "juice-shop.lab"}
    rows: list[dict[str, object]] = []

    def step(what: str, code: int | None) -> None:
        rows.append({"step": what, "reloadExitCode": code, "blockedPathStatus": status_of("GET", "/blocked", headers)})

    def include(path: str) -> None:
        exit_code("sed", "-i", f"'s|include /opt/coraza/config.d/.*|include {path}|'", "/etc/caddy/Caddyfile")

    def write(path: str, content: str) -> None:
        docker("exec", CORAZA, "sh", "-c", f"printf '%s\\n' \"{content}\" > {path}")

    reload = ["caddy", "reload", *CADDY]
    try:
        for _ in range(60):
            try:
                status_of("GET", "/", headers)
                break
            except OSError:
                time.sleep(1)
        step("규칙이 든 파일로 시작", None)
        write(conf, "# empty")
        step("파일에서 규칙을 지우고 caddy reload", exit_code(*reload))
        step("이어서 caddy reload --force", exit_code(*reload, "--force"))
        write("/opt/coraza/config.d/probe-2.conf", "# empty")
        include("/opt/coraza/config.d/probe-2.conf")
        step("include 경로를 바꾸고 caddy reload", exit_code(*reload))
        write("/opt/coraza/config.d/probe-3.conf", bad)
        include("/opt/coraza/config.d/probe-3.conf")
        step("없는 연산자를 쓴 규칙으로 include 경로를 바꾸고 caddy reload", exit_code(*reload))
    finally:
        docker("rm", "-f", CORAZA, check=False)
    return rows


def audit_by_test_id(log: str) -> dict[str, dict[str, object]]:
    """시험 ID → 막혔는지, 걸린 규칙. 규칙 ID는 control-plane 파서와 같이 메시지의 마지막 [id "…"]에서 읽는다."""
    out: dict[str, dict[str, object]] = {}
    for _, record in probe.audit_records(log):
        tx = record["transaction"]
        test_id = (tx["request"]["headers"].get(generate.TEST_ID_HEADER.lower()) or ["(none)"])[0]
        ids = [re.findall(r'\[id "(\d+)"]', m["error_message"])[-1] for m in record.get("messages") or []]
        out[test_id] = {"isInterrupted": tx["is_interrupted"], "ruleIds": ids}
    return out


def replay(tag: str) -> list[dict[str, object]]:
    """요청 세트 v0를 순서대로 보내고, 감사 로그에서 시험 ID로 판정과 걸린 규칙을 찾아 붙인다."""
    sent: list[dict[str, object]] = []
    for name, label, _, _, reqs in generate.build_sets():
        for i, req in enumerate(reqs, start=1):
            test_id = f"{tag}-{generate.test_id(name, i)}"
            sent_input = generate.to_test(name, i, req)["stages"][0]["input"]
            headers = {**sent_input["headers"], generate.TEST_ID_HEADER: test_id}
            data = sent_input.get("data")
            body = data.encode() if data is not None else None
            sent.append(
                {
                    "run": tag,
                    "testId": generate.test_id(name, i),
                    "label": label,
                    "point": req.point,
                    "status": status_of(req.method, req.uri, headers, body),
                }
            )
    time.sleep(2)
    logged = audit_by_test_id(docker("logs", CORAZA))
    for row in sent:
        audit = logged[f"{tag}-{row['testId']}"]
        row["blocked"] = audit["isInterrupted"]
        row["rules"] = sorted(set(audit["ruleIds"]) - SCORING_RULES)
    return sent


def wait_loaded(content: str, seconds: int) -> float | None:
    """표지 요청이 418을 받을 때까지 기다린 시간(초). 그 안에 받지 못하면 None."""
    headers = {
        "Host": "juice-shop.lab",
        "X-DefenseLoop-Policy-Sha256": hashlib.sha256(content.encode()).hexdigest(),
    }
    started = time.monotonic()
    while time.monotonic() - started < seconds:
        if status_of("GET", "/", headers) == 418:
            return round(time.monotonic() - started, 1)
        time.sleep(0.2)
    return None


def count(rows: list[dict[str, object]]) -> dict[str, str]:
    total, blocked = Counter(str(r["label"]) for r in rows), Counter(str(r["label"]) for r in rows if r["blocked"])
    return {label: f"{blocked[label]}/{total[label]}" for label in total}


def start_coraza(image: str, policy_dir: str) -> None:
    run_script = ROOT / "deploy" / "overlays" / "local" / "coraza-run.sh"
    docker(
        "run", "-d", "--name", CORAZA, "--network", NETWORK, "--user", "1000:1000", "--memory", MEMORY_LIMIT,
        "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "-p", f"127.0.0.1:{CORAZA_PORT}:8080",
        "-e", f"BACKEND={JUICE}:3000", "-e", "PORT=8080",
        "-e", f"ANOMALY_INBOUND={ANOMALY_THRESHOLD}", "-e", f"ANOMALY_OUTBOUND={ANOMALY_THRESHOLD}",
        "-e", "CORAZA_AUDIT_ENGINE=On", "-e", f"CORAZA_AUDIT_LOG_PARTS={AUDIT_PARTS}",
        "-e", f"CORAZA_REQ_BODY_LIMIT={BODY_LIMIT}",
        "-v", f"{policy_dir}:/opt/defenseloop/policy:ro",
        "-v", f"{run_script}:/opt/defenseloop/run/coraza-run.sh:ro",
        image, "sh", "/opt/defenseloop/run/coraza-run.sh",
    )  # fmt: skip


def start_with_rejected_policy(image: str) -> dict[str, object]:
    """없는 규칙 번호가 든 정책이 남은 채 Pod가 재시작한 경우. 컨테이너가 끝나면 종료 코드를 남긴다."""
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "defenseloop.conf").write_text(UNKNOWN_RULE, encoding="utf-8", newline="\n")
        start_coraza(image, tmp)
        try:
            state = ""
            for _ in range(20):
                state = docker("inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", CORAZA).strip()
                if not state.startswith("running"):
                    break
                time.sleep(1)
        finally:
            docker("rm", "-f", CORAZA, check=False)
    status, code = state.split()
    return {"status": status, "exitCode": int(code)}


def policy_runs(image: str) -> tuple[list[dict[str, object]], dict[str, object]]:
    with tempfile.TemporaryDirectory() as tmp:
        policy = Path(tmp) / "defenseloop.conf"
        start_coraza(image, tmp)
        try:
            probe.wait_ok(CORAZA_PORT, {}, 60)
            observed = replay("observe")
            hit = {label: {r for row in observed if row["label"] == label for r in row["rules"]}  # type: ignore[attr-defined]
                   for label in ("benign", "attack")}  # fmt: skip
            promoted = sorted(hit["attack"] - hit["benign"])
            content = "".join(f'SecRuleUpdateActionById {r} "deny,status:403"\n' for r in promoted)
            policy.write_text(content, encoding="utf-8", newline="\n")
            apply_seconds = wait_loaded(content, 60)
            blocked = replay("block")

            unknown = content + UNKNOWN_RULE
            policy.write_text(unknown, encoding="utf-8", newline="\n")
            unknown_loaded = wait_loaded(unknown, 10) is not None
            previous_stays = wait_loaded(content, 1) is not None

            policy.write_text("", encoding="utf-8")
            rollback_seconds = wait_loaded("", 60)
            restored = replay("rollback")
            peak = docker("exec", CORAZA, "cat", "/sys/fs/cgroup/memory.peak").strip()
            log = docker("logs", CORAZA)
        finally:
            docker("rm", "-f", CORAZA, check=False)
    # 표지 요청이 감사 로그에 어떻게 남는지. 정책을 바꾼 두 번과 앞의 정책을 확인한 한 번이 418을 받았다.
    probes = [line for line in log.splitlines() if '"transaction"' in line and '[id \\"10000\\"]' in line]
    first_rule = {str(r["testId"]): r["rules"] for r in observed}
    return [*observed, *blocked, *restored], {
        "rulesHitByAttack": len(hit["attack"]),
        "rulesHitByBenign": sorted(hit["benign"]),
        "promotedRules": promoted,
        "blockedWhenObserving": count(observed),
        "blockedAfterPromotion": count(blocked),
        "blockedAfterRollback": count(restored),
        "rulesSameAfterRollback": all(first_rule[str(r["testId"])] == r["rules"] for r in restored),
        "secondsUntilLoaded": {"promotion": apply_seconds, "rollback": rollback_seconds},
        "unknownRuleId": {"loaded": unknown_loaded, "previousPolicyStays": previous_stays},
        "probeAuditRecords": {
            "count": len(probes),
            "interrupted": sum('"is_interrupted":true' in line for line in probes),
        },
        "memoryPeakBytes": int(peak),
        "runScriptLog": [line for line in log.splitlines() if line.startswith("coraza-run:")],
    }


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    images = {
        "coraza": probe.image("deploy/overlays/local/coraza.yaml"),
        "juiceShop": probe.image("deploy/base/juice-shop.yaml"),
    }
    docker("network", "create", NETWORK)
    try:
        docker(
            "run", "-d", "--name", JUICE, "--network", NETWORK, "-p", f"127.0.0.1:{JUICE_PORT}:3000",
            images["juiceShop"],
        )  # fmt: skip
        # Juice Shop이 뜨는 동안 앱이 필요 없는 확인을 한다.
        semantics = reload_semantics(images["coraza"])
        rejected_start = start_with_rejected_policy(images["coraza"])
        probe.wait_ok(JUICE_PORT, {}, 180)
        rows, policy = policy_runs(images["coraza"])
    finally:
        docker("rm", "-f", JUICE, check=False)
        docker("network", "rm", NETWORK, check=False)
    with (out / "requests.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    summary = {"reload": semantics, "startWithRejectedPolicy": rejected_start, "policy": policy}
    env = {
        "kind": "local-probe",
        "note": "로컬 Docker에서 한 번 돌린 동작 확인. 성능·탐지 수치로 쓰지 않는다.",
        "date": datetime.now(UTC).date().isoformat(),
        "os": platform.platform(),
        "docker": docker("version", "--format", "{{.Server.Version}}").strip(),
        "memoryLimit": MEMORY_LIMIT,
        "anomalyThreshold": ANOMALY_THRESHOLD,
        "auditLogParts": AUDIT_PARTS,
        "requestBodyLimit": BODY_LIMIT,
        "requestSet": f"{generate.VERSION} seed {generate.SEED}",
        "images": images,
    }
    for name, value in (("summary", summary), ("env", env)):
        text = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
        (out / f"{name}.json").write_text(text, encoding="utf-8", newline="\n")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
