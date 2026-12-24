"""평가용 요청 세트 v1을 로컬 kind의 Juice Shop에 직접, 그리고 로컬 Coraza를 거쳐 보내고 원자료를 남긴다.

  app  앱에 직접 보낸다. 새로 뜬 앱이어야 한다. 순서를 뒤집어 한 번 더 보내 앱 상태가 결과를 바꾸는지 본다
  waf  같은 앱 앞에 Coraza를 띄우고 관측(모든 규칙이 기록만)과 차단(내용 규칙이 막음)으로 한 번씩 보낸다

test와 holdout의 결과는 파일로만 남긴다. 화면에는 보낸 수와 실행이 온전한지만 나온다.

먼저 앱을 127.0.0.1:13000으로 잇는다. 저장소 루트에서 실행:
  kubectl --context kind-defenseloop -n lab port-forward svc/juice-shop 13000:3000
  uv run --project services/agent python experiments/run-eval-v1-local/run.py app
  uv run --project services/agent python experiments/run-eval-v1-local/run.py waf
"""

import base64
import hashlib
import http.client
import importlib.util
import json
import platform
import re
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
REQUESTS = ROOT / "waf" / "requests"
RESULTS = Path(__file__).parent / "results"
APP_PORT, CORAZA_PORT = 13000, 18092
CORAZA = "dl-run-eval-v1-coraza"
SEND_TRIES, LIMIT_WAIT_SECONDS = 3, 310  # 앱의 횟수 제한은 5분에 100건이다.
# 내용 규칙(라벨 기준서 2-2절)이 든 CRS 파일
CONTENT_FILES = ("913", "930", "931", "932", "933", "934", "941", "942", "943", "944")
# 이미지의 기본 규칙. 관측에서도 깨진 본문을 400으로 막는다. 탐지 결과가 아니다(라벨 기준서 2-2절).
IMAGE_RULES = {"200002", "200007"}
RULE_ID = re.compile(r'\[id "(\d+)"]')
DENIED = re.compile(r'\[client "[^"]*"] Coraza: Access denied')
TOKEN = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]+")

type Row = dict[str, Any]


def load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclass가 모듈을 찾을 때 쓴다.
    spec.loader.exec_module(module)
    return module


generate = load("generate", REQUESTS / "generate.py")
load("eval_v1_values", REQUESTS / "eval_v1_values.py")  # eval_v1이 import한다.
eval_v1 = load("eval_v1", REQUESTS / "eval_v1.py")
app_impact = load("app_impact", ROOT / "eval" / "app_impact.py")
policy_probe = load("policy_probe", ROOT / "experiments" / "probe-coraza-policy-reload" / "run.py")
docker = policy_probe.docker


def send_once(port: int, method: str, uri: str, headers: dict[str, str], body: bytes | None) -> Row:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.putrequest(method, uri, skip_host=True, skip_accept_encoding=True)
        for name, value in headers.items():
            conn.putheader(name, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        response = conn.getresponse()
        return {"status": response.status, "contentType": response.getheader("Content-Type"), "raw": response.read()}
    except OSError, http.client.HTTPException:
        return {"status": None, "contentType": None, "raw": b""}
    finally:
        conn.close()


def send(port: int, method: str, uri: str, headers: dict[str, str], body: bytes | None) -> Row:
    """답이 없거나 횟수 제한에 걸리면 다시 보낸다."""
    for attempt in range(1, SEND_TRIES + 1):
        answer = {**send_once(port, method, uri, headers, body), "attempts": attempt}
        if answer["status"] not in (None, 429):
            break
        if attempt < SEND_TRIES:
            time.sleep(LIMIT_WAIT_SECONDS if answer["status"] == 429 else 2)
    return answer


def items(split: str) -> list[Any]:
    """시험 ID 순서로 보낸다. 배치 순서로 보내면 로그의 시각으로 라벨을 알 수 있다."""
    return sorted((i for i in eval_v1.build_items() if i.split == split), key=eval_v1.test_id)


def send_item(port: int, item: Any) -> tuple[Row, Row]:
    """기록에 적을 것과 앱의 답."""
    spec = eval_v1.to_test(1, item)["stages"][0]["input"]
    body = base64.b64decode(spec["encoded_data"]) if "encoded_data" in spec else None
    if "data" in spec:
        body = spec["data"].encode()
    sent_at = datetime.now(UTC).isoformat(timespec="milliseconds")
    answer = send(port, spec["method"], spec["uri"], spec["headers"], body)
    row = {
        "testId": eval_v1.test_id(item),
        "sentAt": sent_at,
        "status": answer["status"],
        "attempts": answer["attempts"],
    }
    return row, answer


def text_of(answer: Row) -> str:
    kind = answer["contentType"] or ""
    if kind.startswith(("image/", "application/octet-stream")):
        return f"({kind}, {len(answer['raw'])}바이트)"
    return TOKEN.sub("<token>", answer["raw"].decode("utf-8", "replace"))


def keep_body(row: Row, answer: Row, bodies: dict[str, str]) -> Row:
    """본문은 따로 모은다. 같은 본문이 여러 번 온다."""
    text = text_of(answer)
    digest = hashlib.sha256(answer["raw"]).hexdigest()
    bodies[digest] = text
    return {**row, "contentType": answer["contentType"], "bodySha256": digest}


def write_jsonl(path: Path, rows: list[Row]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
    path.write_text(text, encoding="utf-8", newline="\n")


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def get_json(path: str) -> Any:
    answer = send(APP_PORT, "GET", path, generate.BASE_HEADERS, None)
    if answer["status"] != 200:
        sys.exit(f"앱이 GET {path}에 {answer['status']}로 답했다. port-forward가 떠 있는지 본다.")
    return json.loads(answer["raw"])


def solved() -> list[str]:
    return sorted(c["key"] for c in get_json("/api/Challenges/")["data"] if c["solved"])


def environment(note: str) -> Row:
    manifest = json.loads((REQUESTS / "eval-v1" / "manifest.json").read_text(encoding="utf-8"))
    return {
        "kind": "local-kind",
        "note": note,
        "date": datetime.now(UTC).date().isoformat(),
        "os": platform.platform(),
        "app": manifest["target_app"],
        "appVersion": get_json("/rest/admin/application-version")["version"],
        "requestSet": manifest["version"],
        "requestSetSha256": {f["file"]: f["sha256"] for f in manifest["files"]},
    }


def controls_of(split: str) -> dict[str, str]:
    """이 분할의 파일 요청과 견줄 요청(라벨 기준서 4-1절). 이름 → 경로."""
    uris = {app_impact.FIRST_PAGE}
    for item in items(split):
        if item.category == "traversal" and (uri := app_impact.control_uri(item.slot.point, item.value)):
            uris.add(uri)
    return {uri: uri for uri in sorted(uris)}


def impacts(split: str, rows: list[Row], bodies: dict[str, str], controls: dict[str, Row]) -> dict[str, str | None]:
    found = {}
    by_id = {eval_v1.test_id(i): i for i in items(split)}
    for row in rows:
        item = by_id[row["testId"]]
        if item.label != "attack":
            continue
        request = {
            "category": item.category,
            "point": item.slot.point,
            "value": item.value,
            "normalStatus": item.slot.status,
        }
        found[row["testId"]] = app_impact.app_impact(request, {**row, "body": bodies[row["bodySha256"]]}, controls)
    return found


def run_app(out: Path, splits: list[str]) -> None:
    env = environment("앱에 직접 보낸 응답. 첫 번째가 정답에 쓰는 기록이고, 두 번째는 순서를 뒤집어 다시 보낸 것이다.")
    if splits == list(eval_v1.SPLITS) and (dirty := solved()):
        sys.exit(f"앱이 새로 뜬 상태가 아니다(풀린 챌린지 {len(dirty)}개). Pod를 다시 띄운 뒤에 보낸다.")
    kept: dict[str, dict[str, str]] = {split: {} for split in splits}
    controls: dict[str, dict[str, Row]] = {}
    for split in splits:
        controls[split] = {
            uri: keep_body({"uri": uri, "status": answer["status"]}, answer, kept[split])
            for uri in controls_of(split)
            for answer in [send(APP_PORT, "GET", uri, generate.BASE_HEADERS, None)]
        }
    rounds: dict[int, dict[str, list[Row]]] = {1: {}, 2: {}}
    for number, order in ((1, splits), (2, splits[::-1])):
        for split in order:
            chosen = items(split) if number == 1 else items(split)[::-1]
            rows = [keep_body(*send_item(APP_PORT, item), kept[split]) for item in chosen]
            rounds[number][split] = rows
    print(f"앱에 {sum(map(len, rounds[1].values()))}건을 두 번 보냈다.")
    env["solvedAfter"] = solved()
    for split in splits:
        first, second = rounds[1][split], rounds[2][split]
        write_jsonl(out / "app" / split / "requests.jsonl", first)
        write_jsonl(out / "app" / split / "again.jsonl", second)
        write_jsonl(out / "app" / split / "controls.jsonl", list(controls[split].values()))
        write_jsonl(out / "app" / split / "bodies.jsonl", [{"sha256": k, "text": v} for k, v in kept[split].items()])
        before = impacts(split, first, kept[split], controls[split])
        after = impacts(split, second, kept[split], controls[split])
        answers = {row["testId"]: row["status"] for row in second}
        differs = {
            "impact": sorted(t for t in before if before[t] != after[t]),
            "status": sorted(row["testId"] for row in first if row["status"] != answers[row["testId"]]),
        }
        write_json(out / "app" / split / "state-check.json", differs)
        # 앱 상태가 결과를 바꾸는지와 답을 못 받은 요청이 있는지만 말한다. 어느 요청인지는 파일에 있다.
        print(f"{split}: 두 번의 응답 신호가 {'다른 요청이 있다' if differs['impact'] else '모두 같다'}")
        if any(row["status"] in (None, 429) for row in first):
            print(f"{split}: 끝내 답을 받지 못한 요청이 있다")
    write_json(out / "app" / "env.json", env)


def content_rules() -> list[str]:
    """차단 실행에서 막게 할 규칙. 이미지의 CRS 파일에서 차단 동작(block)이 있는 내용 규칙을 모두 고른다."""
    found = []
    for number in CONTENT_FILES:
        text = docker("exec", CORAZA, "sh", "-c", f"cat /opt/coraza/owasp-crs/rules/REQUEST-{number}-*.conf")
        joined = re.sub(r"(?m)^\s*#.*$", "", text).replace("\\\n", " ")
        for line in joined.splitlines():
            rule = re.search(r"\bid:(\d+)", line)
            if rule and re.search(r'[",\s]block[",\s]', line):
                found.append(rule[1])
    return sorted(found)


def start_coraza(policy_dir: str) -> str:
    """로컬 kind의 Coraza와 같은 이미지와 설정(deploy/overlays/local/coraza.yaml). 뒤에는 port-forward한 앱을 둔다."""
    image: str = policy_probe.probe.image("deploy/overlays/local/coraza.yaml")
    script = ROOT / "deploy" / "overlays" / "local" / "coraza-run.sh"
    docker(
        "run", "-d", "--name", CORAZA, "--user", "1000:1000", "--memory", policy_probe.MEMORY_LIMIT,
        "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "-p", f"127.0.0.1:{CORAZA_PORT}:8080",
        "-e", f"BACKEND=host.docker.internal:{APP_PORT}", "-e", "PORT=8080",
        "-e", f"ANOMALY_INBOUND={policy_probe.ANOMALY_THRESHOLD}",
        "-e", f"ANOMALY_OUTBOUND={policy_probe.ANOMALY_THRESHOLD}",
        "-e", "CORAZA_AUDIT_ENGINE=On", "-e", f"CORAZA_AUDIT_LOG_PARTS={policy_probe.AUDIT_PARTS}",
        "-e", f"CORAZA_REQ_BODY_LIMIT={policy_probe.BODY_LIMIT}",
        "-v", f"{policy_dir}:/opt/defenseloop/policy:ro",
        "-v", f"{script}:/opt/defenseloop/run/coraza-run.sh:ro",
        image, "sh", "/opt/defenseloop/run/coraza-run.sh",
    )  # fmt: skip
    return image


def wait_for_policy(content: str) -> None:
    """표지 요청이 418을 받으면 이 정책이 켜진 것이다."""
    headers = {**generate.BASE_HEADERS, "X-DefenseLoop-Policy-Sha256": hashlib.sha256(content.encode()).hexdigest()}
    for _ in range(300):
        if send_once(CORAZA_PORT, "GET", "/", headers, None)["status"] == 418:
            break
        time.sleep(0.2)
    else:
        sys.exit("60초를 기다려도 정책이 켜지지 않았다.")
    if send_once(CORAZA_PORT, "GET", "/", generate.BASE_HEADERS, None)["status"] != 200:
        sys.exit("Coraza 뒤의 앱이 답하지 않는다. port-forward가 떠 있는지 본다.")


def audit_lines() -> dict[str, list[str]]:
    """시험 ID → 감사 로그 줄. 줄은 고치지 않는다."""
    header = generate.TEST_ID_HEADER.lower()
    found: dict[str, list[str]] = {}
    for line in docker("logs", CORAZA).split("\n"):
        if line.startswith("{") and '"transaction"' in line:
            headers = json.loads(line)["transaction"]["request"]["headers"]
            found.setdefault((headers.get(header) or [""])[0], []).append(line.rstrip("\r"))
    return found


def judged(line: str) -> tuple[bool, set[str], str | None]:
    """막혔는지, 걸린 규칙, 막은 규칙."""
    record = json.loads(line)
    texts = [m["error_message"] for m in record.get("messages") or []]
    denied = next((t for t in texts if DENIED.match(t)), None)
    interrupted = record["transaction"]["is_interrupted"]
    rules = {RULE_ID.findall(t)[-1] for t in texts}
    return interrupted, rules, RULE_ID.findall(denied)[-1] if interrupted and denied else None


def run_waf(out: Path, splits: list[str]) -> None:
    env = environment("로컬 Coraza를 한 번씩 거친 기록. observe는 모든 규칙이 관측, block은 내용 규칙만 차단이다.")
    observed: dict[str, set[str]] = {}
    with tempfile.TemporaryDirectory() as folder:
        env["coraza"] = start_coraza(folder)
        try:
            policy = Path(folder) / "defenseloop.conf"
            for _ in range(60):
                if send_once(CORAZA_PORT, "GET", "/", generate.BASE_HEADERS, None)["status"] is not None:
                    break
                time.sleep(1)
            blocking = content_rules()
            seen: dict[str, int] = {}
            for mode in ("observe", "block"):
                content = "".join(f'SecRuleUpdateActionById {r} "deny,status:403"\n' for r in blocking)
                content = content if mode == "block" else ""
                policy.write_text(content, encoding="utf-8", newline="\n")
                wait_for_policy(content)
                rows = {split: [send_item(CORAZA_PORT, item)[0] for item in items(split)] for split in splits}
                time.sleep(3)  # 마지막 기록이 나올 때까지
                logged = audit_lines()
                broken = False
                for split in splits:
                    lines, wrong = [], []
                    for row in rows[split]:
                        mine = logged.get(row["testId"], [])[seen.get(row["testId"], 0) :]
                        seen[row["testId"]] = seen.get(row["testId"], 0) + len(mine)
                        lines += mine
                        if len(mine) != 1 or row["status"] is None or row["attempts"] > 1:
                            wrong.append({"testId": row["testId"], "reason": "기록이 하나가 아니거나 다시 보냈다"})
                            continue
                        interrupted, rules, stopped_by = judged(mine[0])
                        if mode == "observe":
                            observed[row["testId"]] = rules
                            expected = interrupted and (stopped_by in IMAGE_RULES or row["status"] == 413)
                        else:
                            by_image = stopped_by in IMAGE_RULES or row["status"] == 413
                            expected = by_image or bool(observed.get(row["testId"], set()) & set(blocking))
                        if interrupted != expected:
                            wrong.append({"testId": row["testId"], "reason": "막힌 것이 정책과 맞지 않는다"})
                    write_jsonl(out / mode / split / "requests.jsonl", rows[split])
                    (out / mode / split / "audit.jsonl").write_text(
                        "".join(line + "\n" for line in lines), encoding="utf-8", newline="\n"
                    )
                    write_json(out / mode / split / "check.json", {"wrong": wrong})
                    broken = broken or bool(wrong)
                    state = "어긋난 요청이 있다" if wrong else "온전하다"
                    print(f"{mode} {split}: {len(rows[split])}건을 보냈다. {state}")
                if broken and mode == "observe":
                    sys.exit("관측 실행이 온전하지 않다. 차단 실행을 하지 않는다. 까닭은 check.json에 있다.")
            env["blockingRules"] = blocking
        finally:
            docker("rm", "-f", CORAZA, check=False)
    write_json(out / "waf-env.json", env)


def main() -> None:
    args = sys.argv[1:]
    if not args or args[0] not in ("app", "waf"):
        sys.exit(__doc__)
    # 도구를 시험할 때는 분할 하나와 저장할 곳을 준다: run.py app train <폴더>
    splits = [args[1]] if len(args) > 1 else list(eval_v1.SPLITS)
    out = Path(args[2]) if len(args) > 2 else RESULTS
    (run_app if args[0] == "app" else run_waf)(out, splits)


if __name__ == "__main__":
    main()
