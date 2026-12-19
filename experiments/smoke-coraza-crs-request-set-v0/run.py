"""요청 세트 v0를 로컬 kind의 Juice Shop(직접)과 Coraza + CRS(경유)에 보내고 요청마다 결과를 남긴다.

먼저 두 port-forward를 띄워 둔다(README 참고). 저장소 루트에서 실행:
  uv run --project services/agent python experiments/smoke-coraza-crs-request-set-v0/run.py \
    <ftw 실행 파일> experiments/smoke-coraza-crs-request-set-v0/results
"""

import hashlib
import json
import platform
import re
import subprocess
import sys
import tempfile
import urllib.request
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REQ_DIR = ROOT / "waf" / "requests"
sys.path.insert(0, str(REQ_DIR))
import generate  # noqa: E402  (waf/requests/generate.py)

KUBECTL = ["kubectl", "--context", "kind-defenseloop", "-n", "lab"]
FTW_VERSION = "2.8.0"
# CRS가 점수를 합산·보고할 때 붙는 규칙. 요청 내용이나 메서드 때문에 걸린 규칙과 구분해서 본다.
SCORING_RULES = {"949110", "980170"}
METHOD_RULE = "911100"
# 점수가 모자라 통과하는 요청도 규칙 기록이 남는지 보는 확인 요청. Host가 숫자 IP면 920350(warning, 3점)만 걸린다.
PROBE_URI = "/rest/languages?probe=numeric-host"
PROBE_RULE = "920350"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
SENT_AND_RECEIVED = re.compile(rf"{generate.TEST_ID_HEADER}: (\S+).*?received data - \"HTTP/1\.1 (\d{{3}})", re.S)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_generated() -> dict[str, object]:
    manifest: dict[str, object] = json.loads((REQ_DIR / "generated" / "manifest.json").read_text(encoding="utf-8"))
    for s in manifest["sets"]:  # type: ignore[attr-defined]
        if sha256_file(REQ_DIR / "generated" / s["file"]) != s["sha256"]:
            sys.exit(f"{s['file']}가 manifest와 다르다. just reqset으로 다시 만든다.")
    return manifest


def run_ftw(ftw: str, config: str, include: str | None) -> dict[str, int]:
    """go-ftw를 돌리고 요청별 실제 상태 코드를 돌려준다.

    go-ftw의 JSON 출력에는 상태 코드가 없어 debug 로그에서 읽는다.
    """
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [ftw, "run", "--config", str(REQ_DIR / config), "-d", str(REQ_DIR / "generated")]
        cmd += ["-o", "json", "-f", str(Path(tmp) / "out.json"), "--debug"]
        if include:
            cmd += ["-i", include]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        summary = json.loads((Path(tmp) / "out.json").read_text(encoding="utf-8"))
    statuses = {m.group(1): int(m.group(2)) for m in SENT_AND_RECEIVED.finditer(ANSI.sub("", proc.stderr))}
    sent = len(summary["success"]) + len(summary["failed"])  # run에는 건너뛴(-i에 안 맞는) 시험도 들어간다.
    if sent != len(statuses):
        sys.exit(f"{config}: go-ftw는 {sent}건을 보냈는데 상태 코드는 {len(statuses)}건만 읽었다.")
    return statuses


def coraza_rules(since: datetime) -> tuple[dict[str, list[str]], list[dict[str, object]], str]:
    """Coraza 로그에서 test ID별로 걸린 규칙을 모은다.

    규칙 기록(error log)에는 test ID가 없다. audit log의 transaction(요청 헤더 포함)과 unique_id로 잇는다.
    이 이미지의 audit log는 RelevantOnly(4xx·5xx, x04 제외)라서 2xx·3xx·404 응답의 규칙 기록은 잇지 못한다.
    그런 기록은 따로 돌려준다.
    """
    out = subprocess.run(
        [*KUBECTL, "logs", "deploy/coraza", f"--since-time={since.strftime('%Y-%m-%dT%H:%M:%SZ')}"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=True,
    ).stdout  # fmt: skip
    tx_to_test: dict[str, str] = {}
    rules: dict[str, list[str]] = defaultdict(list)
    uris: dict[str, str] = {}
    crs = ""
    for line in out.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "transaction" in entry:
            tx = entry["transaction"]
            header = tx["request"]["headers"].get(generate.TEST_ID_HEADER.lower())
            if header:
                tx_to_test[tx["id"]] = header[0]
            continue
        msg = entry.get("msg", "")
        unique_id = re.search(r'\[unique_id "([^"]+)"\]', msg)
        rule_id = re.search(r'\[id "(\d+)"\]', msg)
        if unique_id and rule_id:
            rules[unique_id.group(1)].append(rule_id.group(1))
            uri = re.search(r'\[uri "([^"]*)"\]', msg)
            uris[unique_id.group(1)] = uri.group(1) if uri else ""
            ver = re.search(r'\[ver "([^"]+)"\]', msg)
            crs = ver.group(1) if ver else crs
    by_test = {test: sorted(set(rules.get(tx, []))) for tx, test in tx_to_test.items()}
    unjoined: list[dict[str, object]] = [
        {"uniqueId": u, "uri": uris[u], "rules": sorted(set(r))} for u, r in rules.items() if u not in tx_to_test
    ]
    return by_test, unjoined, crs


def send_probe() -> int:
    req = urllib.request.Request(f"http://127.0.0.1:18080{PROBE_URI}", headers={"Host": "127.0.0.1"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        status: int = resp.status
    return status


def pod_image(app: str) -> str:
    jsonpath = "{.items[0].status.containerStatuses[0].imageID}"
    cmd = [*KUBECTL, "get", "pod", "-l", f"app={app}", "-o", f"jsonpath={jsonpath}"]
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()


def verdict(expected: int, status: int, rules: list[str] | None) -> str:
    if status == expected:
        return "pass"
    if status == 403:
        content = set(rules or []) - SCORING_RULES - {METHOD_RULE}
        return "blocked-content" if content else "blocked-method-only" if rules else "blocked"
    return "not-blocked" if expected == 403 else "other"


def main() -> None:
    ftw, out_dir = sys.argv[1], Path(sys.argv[2])
    manifest = check_generated()
    since = datetime.now(UTC) - timedelta(seconds=5)
    app = run_ftw(ftw, "ftw-app-local.yaml", r"^(100|200)-")  # 정상 세트만 앱에 직접 보낸다.
    waf = run_ftw(ftw, "ftw-coraza-local.yaml", None)
    probe_status = send_probe()
    by_test, hits, crs = coraza_rules(since)
    probe_logged = any(h["uri"] == PROBE_URI and PROBE_RULE in h["rules"] for h in hits)  # type: ignore[operator]
    unjoined = [h for h in hits if h["uri"] != PROBE_URI]

    out_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for name, label, _, _, reqs in generate.build_sets():
        for i, req in enumerate(reqs, start=1):
            tid = generate.test_id(name, i)
            rules = by_test.get(tid)
            rows.append(
                {
                    "testId": tid,
                    "set": name,
                    "label": label,
                    "category": req.category,
                    "point": req.point,
                    "method": req.method,
                    "expected": req.status,
                    "app": app.get(tid),
                    "coraza": waf[tid],
                    "rules": rules,  # None: audit log에 없는 응답이라 규칙 기록을 잇지 못함
                    "verdict": verdict(req.status, waf[tid], rules),
                }
            )
    with (out_dir / "results.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    with (out_dir / "unjoined-rule-hits.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for hit in unjoined:
            f.write(json.dumps(hit, ensure_ascii=False) + "\n")
    env = {
        "kind": "local-smoke",
        "note": "로컬 kind 단일 노드에서 소규모 세트로 한 번 돌린 기능 확인. 평가 수치로 쓰지 않는다.",
        "date": datetime.now(UTC).strftime("%Y-%m-%d"),
        "os": platform.platform(),
        "goFtw": FTW_VERSION,
        "goFtwSha256": sha256_file(Path(ftw)),
        "goFtwMode": "cloud",
        "coraza": pod_image("coraza"),
        "crs": crs,
        "crsSettings": "BLOCKING_PARANOIA=1, ANOMALY_INBOUND=5, allowed_methods=GET HEAD POST OPTIONS(이미지 기본값)",
        "juiceShop": pod_image("juice-shop"),
        "requestSet": f"{manifest['version']} seed {manifest['seed']}",
        "requestSetGeneratorSha256": manifest["generator_sha256"],
        "requests": len(rows),
        # unjoined-rule-hits.jsonl이 비었을 때 "통과한 요청에 걸린 규칙이 없었다"로 읽어도 되는지의 근거
        "subThresholdProbeStatus": probe_status,
        "subThresholdProbeRuleLogged": probe_logged,
    }
    (out_dir / "env.json").write_text(json.dumps(env, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    for name in ("benign-flow", "hard-negative", "attack"):
        mine = [r for r in rows if r["set"] == name]
        sent = [r for r in mine if r["app"] is not None]
        app_note = (
            f"앱 직접 기대 일치 {sum(r['app'] == r['expected'] for r in sent)}/{len(sent)}"
            if sent
            else "앱 직접 안 보냄"
        )
        print(f"{name}: {len(mine)}건, {app_note}, Coraza {dict(Counter(r['verdict'] for r in mine))}")
    print(f"audit log에 잇지 못한 규칙 기록: {len(unjoined)}건")


if __name__ == "__main__":
    main()
