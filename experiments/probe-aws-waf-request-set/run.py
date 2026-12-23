"""AWS WAF에 요청 세트를 보내, 요청마다 걸린 규칙과 막혔는지를 기록한다.

미니 스택이 떠 있어야 한다. AWS에는 조회만 보낸다. 저장소 루트에서 실행:
  just aws-measure             # 재검증용 v0. 모든 규칙이 관측(Count)일 때 보낸다. 로그가 늦는 정도도 잰다
  just aws-measure-v1 observe  # 평가용 v1. 모든 규칙이 관측일 때 분할마다 따로 보낸다
  just aws-measure-v1 block    # 평가용 v1. 공격을 찾는 규칙이 차단일 때 다시 보낸다. observe를 먼저 돌린다

정상 요청에 걸린 규칙 목록(policies/aws-managed-normal-request-rules.json)은 v0 기록에서 만든다
(just normal-request-rules). v1 기록은 섞이지 않게 results-v1/에 따로 둔다.

AWS_WAF_* 환경 변수는 scripts/with-mini-stack.py가 넣는다.
"""

import base64
import http.client
import importlib.util
import json
import os
import re
import statistics
import subprocess
import sys
import time
import uuid
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
REQUESTS = ROOT / "waf" / "requests"
RESULTS = Path(__file__).parent / "results"
RESULTS_V1 = Path(__file__).parent / "results-v1"
FORM_RULES = ROOT / "infra" / "terraform" / "mini-stack" / "request-form-rules.json"
LOG_POLL_SECONDS = 15
LOG_WAIT_SECONDS = 20 * 60  # control-plane이 기다리는 시간(max-log-wait 15분)보다 길게 본다.
CUT_WAIT_SECONDS = 3 * 60  # 로그가 없는 것이 ALB가 끊은 요청(400)뿐이면 이만큼만 더 본다.
CLOCK_MARGIN_MS = 5 * 60 * 1000
# 로그 전달을 설정할 때 AWS가 같은 로그 그룹에 남기는 확인용 스트림. WAF 로그가 아니라 문장 하나가 들어 있다.
VALIDATION_STREAM = "log_stream_created_by_aws_to_validate_log_delivery_subscriptions"
MAX_QUERY_FAILURES = 5  # 이어서 이만큼 실패하면 로그인이 끝났거나 권한이 없는 것으로 본다.
ACCOUNT_ID = re.compile(r"(?<!\d)(?<!v1-)\d{12}(?!\d)")  # v1의 시험 ID에는 v1- 뒤가 숫자 12자리인 것도 있다.
EXAMPLE_ACCOUNT = "111122223333"  # AWS 문서의 예시 계정
PROBE_RULE = "defenseloop-policy-probe"
PROBE_HEADER = "X-DefenseLoop-Policy-Sha256"
PROBE_ROUNDS = 5  # 이어서 이만큼 418이 와야 정책이 켜진 것으로 본다. 한 주소 뒤에서 일부만 켜졌을 수 있다.
PROBE_SECONDS = 3
POLICY_WAIT_SECONDS = 10 * 60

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


def aws(profile: str, *args: str) -> Any:
    done = subprocess.run(
        ["aws", *args, "--region", os.environ["AWS_WAF_REGION"], "--profile", profile, "--output", "json"],
        capture_output=True,
        env={**os.environ, "AWS_PAGER": "", "AWS_CLI_OUTPUT_ENCODING": "UTF-8"},
    )
    if done.returncode != 0:
        raise RuntimeError(done.stderr.decode("utf-8", "replace").strip())
    return json.loads(done.stdout.decode("utf-8"))


def check_rules(web_acl: dict[str, Any], mode: str) -> tuple[dict[str, str], set[str]]:
    """관리형 규칙 그룹의 버전과, 차단으로 적힌 규칙. 규칙의 동작이 mode와 다르면 멈춘다.

    observe는 모두 관측이어야 한다. 막힌 요청의 로그에는 걸린 규칙이 다 남지 않는다.
    block은 요청 형태를 보는 규칙만 관측이고 나머지는 차단이어야 한다.
    """
    form_rules = set(json.loads(FORM_RULES.read_text(encoding="utf-8")))
    groups: dict[str, str] = {}
    blocking: set[str] = set()
    for rule in web_acl["Rules"]:
        group = rule["Statement"].get("ManagedRuleGroupStatement")
        if group is None:
            continue
        overrides = group.get("RuleActionOverrides", [])
        if not overrides:
            sys.exit(f"{group['Name']}에 관측으로 덮어쓴 규칙이 없다. 모두 AWS의 기본 동작(대부분 차단)으로 돈다.")
        actions = {o["Name"]: next(iter(o["ActionToUse"])) for o in overrides}
        if mode == "observe":
            if wrong := [name for name, action in actions.items() if action != "Count"]:
                sys.exit(f"관측이 아닌 규칙이 있다: {', '.join(wrong)}. 처음 정책으로 되돌린 뒤에 잰다.")
        elif wrong := [n for n, action in actions.items() if action != ("Count" if n in form_rules else "Block")]:
            sys.exit(
                f"차단 실행의 정책이 아니다. {group['Name']}에서 동작이 다른 규칙: {', '.join(wrong)}. "
                "미니 스택 README의 '차단 실행'대로 Web ACL을 새로 만든 뒤에 보낸다."
            )
        groups[group["Name"]] = group["Version"]
        blocking |= {name for name, action in actions.items() if action == "Block"}
    return groups, blocking


def send_one(url: str, method: str, path: str, headers: dict[str, str], body: bytes | None) -> int | None:
    """응답 코드. 응답을 받지 못했으면 None."""
    target = urlsplit(url)
    conn = http.client.HTTPConnection(target.hostname or "", target.port, timeout=20)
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
    except (OSError, http.client.HTTPException) as e:
        print(f"  응답 없음: {method} {path}: {e}")
        return None
    finally:
        conn.close()


def wait_for_policy(web_acl: dict[str, Any]) -> None:
    """ALB의 주소마다 지금 정책의 표지 규칙이 답할 때까지 기다린다.

    Web ACL을 새로 만든 직후에는 옛 정책이 답하거나 WAF 없이 통과할 수 있다.
    """
    probe = next(rule for rule in web_acl["Rules"] if rule["Name"] == PROBE_RULE)
    marker = base64.b64decode(probe["Statement"]["ByteMatchStatement"]["SearchString"]).decode()
    headers = {**generate.BASE_HEADERS, PROBE_HEADER: marker}
    deadline = time.time() + POLICY_WAIT_SECONDS
    rounds = 0
    while rounds < PROBE_ROUNDS:
        if time.time() > deadline:
            sys.exit(
                f"{POLICY_WAIT_SECONDS // 60}분을 기다려도 지금 정책이 켜지지 않았다. Web ACL이 ALB에 붙어 있는지 본다."
            )
        answers = [send_one(url, "GET", "/", headers, None) for url in os.environ["AWS_WAF_PROBE_URLS"].split(",")]
        rounds = rounds + 1 if all(status == 418 for status in answers) else 0
        time.sleep(PROBE_SECONDS)


def v0_requests() -> Iterator[tuple[Row, dict[str, Any]]]:
    """기록에 적을 것과 보낼 요청."""
    for name, label, _, _, requests in generate.build_sets():
        for index, request in enumerate(requests, start=1):
            row = {
                "testId": generate.test_id(name, index),
                "label": label,
                "category": request.category,
                "point": request.point,
            }
            yield row, generate.to_test(name, index, request)["stages"][0]["input"]


def v1_requests(split: str) -> Iterator[tuple[Row, dict[str, Any]]]:
    for item in eval_v1.build_items():
        if item.split != split:
            continue
        stage = eval_v1.to_test(1, item)["stages"][0]
        row = {
            "testId": eval_v1.test_id(item),
            "label": item.label,
            "category": item.category,
            "point": item.slot.point,
        }
        if item.label == "benign":  # 위험 요청에 적힌 코드(403)는 앱의 응답이 아니다.
            row["expectedStatus"] = stage["output"]["status"]
        yield row, stage["input"]


def send_all(url: str, run: str, mode: str, requests: Iterable[tuple[Row, dict[str, Any]]]) -> list[Row]:
    rows: list[Row] = []
    for row, sent in requests:
        body = base64.b64decode(sent["encoded_data"]) if "encoded_data" in sent else None
        if "data" in sent:
            body = sent["data"].encode()
        headers = {**sent["headers"], generate.TEST_ID_HEADER: f"{run}-{row['testId']}"}
        started = time.time()
        status = send_one(url, sent["method"], sent["uri"], headers, body)
        rows.append(
            {
                "run": mode,
                **row,
                "status": status,
                "sentAtMs": int(started * 1000),
                "durationMs": round((time.time() - started) * 1000),
            }
        )
    return rows


def matched(record: dict[str, Any]) -> dict[str, Any]:
    """막혔는지와 걸린 규칙. control-plane의 파서(AwsWafLogParser)와 같은 필드를 본다.

    막혔으면 요청을 끝낸 규칙을 따로 적는다. WAF는 거기서 검사를 멈추므로 뒤의 규칙은 rules에 없다.
    """
    rules = list(record.get("nonTerminatingMatchingRules") or [])
    ended = []
    for group in record.get("ruleGroupList") or []:
        rules += group.get("nonTerminatingMatchingRules") or []
        ended += [group["terminatingRule"]] if group.get("terminatingRule") else []
    blocked = record["action"] != "ALLOW"
    found: dict[str, Any] = {"blocked": blocked, "rules": sorted({rule["ruleId"] for rule in rules + ended})}
    if blocked:
        found["blockedBy"] = sorted({rule["ruleId"] for rule in ended})
    return found


def test_id_of(record: dict[str, Any]) -> str:
    for header in record["httpRequest"].get("headers") or []:
        if header["name"].lower() == generate.TEST_ID_HEADER.lower():
            return str(header["value"])
    return ""


def query_logs(start_ms: int) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = aws(
        os.environ["AWS_WAF_LOG_PROFILE"], "logs", "filter-log-events",
        "--log-group-name", os.environ["AWS_WAF_LOG_GROUP"], "--start-time", str(start_ms),
    )["events"]  # fmt: skip
    return events


def collect(run: str, batches: list[tuple[list[Row], Path]]) -> int:
    """로그를 찾아 기록에 붙이고 원문을 묶음마다 다른 파일에 남긴다. 로그 이벤트 하나에 든 기록의 최대 수를 돌려준다.

    조회가 한두 번 실패해도 보낸 기록을 버리지 않게 다음 간격에 다시 읽는다.
    """
    by_id = {f"{run}-{row['testId']}": (row, raw) for rows, raw in batches for row in rows}
    sent = [row for rows, _ in batches for row in rows]
    for _, raw in batches:
        raw.write_text("", encoding="utf-8")
    seen: set[str] = set()
    most = 0
    failures = 0
    deadline = time.time() + LOG_WAIT_SECONDS
    only_cut_since: float | None = None
    while True:
        try:
            found = query_logs(sent[0]["sentAtMs"] - CLOCK_MARGIN_MS)
            failures = 0
        except RuntimeError as e:
            found = []
            failures += 1
            print(f"  로그를 읽지 못했다({failures}번째): {e}")
        now = int(time.time() * 1000)
        for event in found:
            records = [line for line in event["message"].splitlines() if line.strip()]
            if event["eventId"] in seen or event["logStreamName"] == VALIDATION_STREAM:
                continue
            seen.add(event["eventId"])
            most = max(most, len(records))
            for line in records:
                record = json.loads(line)
                if (test_id := test_id_of(record)) not in by_id:
                    continue  # 상태 검사나 표지 요청
                row, raw = by_id[test_id]
                with raw.open("a", encoding="utf-8", newline="\n") as out:
                    out.write(ACCOUNT_ID.sub(EXAMPLE_ACCOUNT, line) + "\n")
                row["logRecords"] = row.get("logRecords", 0) + 1
                row.update(matched(record))
                row["logIngestedAfterMs"] = event["ingestionTime"] - row["sentAtMs"]
                row["logSeenAfterMs"] = now - row["sentAtMs"]
        missing = [row for row in sent if "logRecords" not in row]
        print(f"  로그 {len(sent) - len(missing)}/{len(sent)}건")
        if not missing or failures >= MAX_QUERY_FAILURES or time.time() > deadline:
            return most
        if all(row["status"] == 400 for row in missing):
            only_cut_since = only_cut_since or time.time()
            if time.time() - only_cut_since >= CUT_WAIT_SECONDS:
                return most
        time.sleep(LOG_POLL_SECONDS)


def spread(rows: list[dict[str, Any]], key: str) -> dict[str, float] | None:
    values = [row[key] / 1000 for row in rows if key in row]
    if not values:
        return None
    return {"min": round(min(values), 1), "median": round(statistics.median(values), 1), "max": round(max(values), 1)}


def read_jsonl(path: Path) -> list[Row]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def write_requests(folder: Path, rows: list[Row]) -> None:
    with (folder / "requests.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def summarize(rows: list[Row], most: int) -> dict[str, Any]:
    return {
        "sent": len(rows),
        "sendSeconds": round((rows[-1]["sentAtMs"] - rows[0]["sentAtMs"] + rows[-1]["durationMs"]) / 1000, 1),
        "withoutResponse": [row["testId"] for row in rows if row["status"] is None],
        "withoutLog": [row["testId"] for row in rows if "logRecords" not in row],
        "moreThanOneLog": [row["testId"] for row in rows if row.get("logRecords", 0) > 1],
        "blocked": [row["testId"] for row in rows if row.get("blocked")],
        "maxRecordsPerLogEvent": most,
        "logIngestedAfterSeconds": spread(rows, "logIngestedAfterMs"),
        "logSeenAfterSeconds": spread(rows, "logSeenAfterMs"),
    }


def read_web_acl() -> dict[str, Any]:
    web_acl: dict[str, Any] = aws(
        os.environ["AWS_WAF_EXECUTOR_PROFILE"], "wafv2", "get-web-acl", "--scope", "REGIONAL",
        "--name", os.environ["AWS_WAF_WEB_ACL_NAME"], "--id", os.environ["AWS_WAF_WEB_ACL_ID"],
    )["WebACL"]  # fmt: skip
    return web_acl


def environment(note: str, groups: dict[str, str]) -> dict[str, Any]:
    return {
        "kind": "aws-mini-stack",
        "note": note,
        "date": datetime.now(UTC).date().isoformat(),
        "region": os.environ["AWS_WAF_REGION"],
        "sentThrough": "SSM port forwarding",
        "logPollSeconds": LOG_POLL_SECONDS,
        "managedRuleGroups": groups,
    }


def measure_v0() -> None:
    groups, _ = check_rules(read_web_acl(), "observe")
    query_logs(int(time.time() * 1000))  # 로그를 읽을 권한이 없으면 보내기 전에 멈춘다.
    manifest = json.loads((REQUESTS / "generated" / "manifest.json").read_text(encoding="utf-8"))

    RESULTS.mkdir(exist_ok=True)
    run = uuid.uuid4().hex
    print("요청 세트를 보낸다.")
    rows = send_all(os.environ["AWS_WAF_URL"], run, "observe", v0_requests())
    write_requests(RESULTS, rows)  # 로그를 기다리는 동안 응답 코드를 볼 수 있게 먼저 남긴다.
    print(f"로그를 기다린다(최대 {LOG_WAIT_SECONDS // 60}분).")
    most = collect(run, [(rows, RESULTS / "raw-logs.jsonl")])

    summary = summarize(rows, most)
    env = {
        **environment("미니 스택에서 한 번 잰 동작 확인. 성능·탐지 수치로 쓰지 않는다.", groups),
        "requestSet": f"{generate.VERSION} seed {generate.SEED}",
        "requestSetSha256": {s["name"]: s["sha256"] for s in manifest["sets"]},
        "juiceShop": manifest["target_app"],
    }
    write_requests(RESULTS, rows)
    write_json(RESULTS / "summary.json", summary)
    write_json(RESULTS / "env.json", env)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if summary["withoutLog"]:
        sys.exit(
            "로그가 없는 요청이 있다. 재검증은 모든 요청의 로그가 있어야 끝나므로, 원인을 찾기 전에는 승인하지 않는다."
        )
    if summary["blocked"]:
        sys.exit("모두 관측인데 막힌 요청이 있다. 관측으로 덮어쓰지 않은 규칙이 있는지 본다.")


def read_observed(env: dict[str, Any]) -> dict[str, dict[str, Row]]:
    """차단 실행과 짝지을 관측 기록. 분할마다 로그가 있는 요청만 돌려준다.

    막힌 요청의 로그에는 걸린 규칙이 다 남지 않아, 같은 요청의 관측 기록이 온전해야 견줄 수 있다.
    """
    path = RESULTS_V1 / "observe" / "env.json"  # 끝까지 돈 실행에만 있다.
    before = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    if any(before.get(key) != env[key] for key in ("managedRuleGroups", "requestSetSha256")):
        sys.exit("같은 요청 세트와 규칙 그룹 버전으로 잰 관측 기록이 없다. just aws-measure-v1 observe를 먼저 돌린다.")
    if before["date"] != env["date"]:
        print(f"관측 기록을 {before['date']}에 쟀다. 다른 회차의 기록이면 이번 회차에서 다시 잰 뒤에 견준다.")
    observed: dict[str, dict[str, Row]] = {}
    for split in eval_v1.SPLITS:
        rows = read_jsonl(RESULTS_V1 / "observe" / split / "requests.jsonl")
        # 400은 ALB가 WAF 앞에서 끊은 것일 수 있어 로그가 없어도 넘어간다.
        if lost := [row["testId"] for row in rows if "logRecords" not in row and row["status"] != 400]:
            sys.exit(f"관측 기록에 로그가 없는 요청이 {len(lost)}건 있다({split}). 관측을 다시 재야 한다.")
        observed[split] = {row["testId"]: row for row in rows if "logRecords" in row}
    return observed


def compare_with_observe(rows: list[Row], observed: dict[str, Row], blocking: set[str]) -> dict[str, list[str]]:
    """차단인 규칙에 관측 실행에서 걸렸는데 막히지 않았거나, 걸리지 않았는데 막힌 요청. 로그가 없으면 견주지 못한다."""
    differs: list[str] = []
    not_compared: list[str] = []
    for row in rows:
        before = observed.get(row["testId"])
        if before is None or "logRecords" not in row:
            not_compared.append(row["testId"])
        elif row["blocked"] != bool(blocking.intersection(before["rules"])):
            differs.append(row["testId"])
    return {"differsFromObserve": differs, "notCompared": not_compared}


def measure_v1(mode: str) -> None:
    manifest = json.loads((eval_v1.OUT / "manifest.json").read_text(encoding="utf-8"))
    web_acl = read_web_acl()
    groups, blocking = check_rules(web_acl, mode)
    env = {
        **environment(
            "평가용 요청 세트를 분할마다 따로 보낸 기록. test와 holdout은 규칙을 정하는 근거로 쓰지 않는다.", groups
        ),
        "mode": mode,
        "blockingRules": sorted(blocking),
        "requestSet": manifest["version"],
        "requestSetSha256": {f["file"]: f["sha256"] for f in manifest["files"]},
        "juiceShop": manifest["target_app"],
    }
    observed = read_observed(env) if mode == "block" else {}
    query_logs(int(time.time() * 1000))  # 로그를 읽을 권한이 없으면 보내기 전에 멈춘다.
    print("지금 정책이 켜졌는지 확인한다.")
    wait_for_policy(web_acl)

    # 중간에 끊기면 앞 실행의 파일과 섞인다. 앞의 것을 먼저 지우고, env.json은 끝까지 돌았을 때만 쓴다.
    for name in ("env.json", "summary.json", "raw-logs.jsonl", "requests.jsonl"):
        for path in (RESULTS_V1 / mode).rglob(name):
            path.unlink()

    run = uuid.uuid4().hex
    batches: dict[str, list[Row]] = {}
    for split in eval_v1.SPLITS:  # 학습이 마지막이다. 리뷰를 쌓는 요청이 여기에만 있다.
        print(f"요청을 보낸다: {split}")
        folder = RESULTS_V1 / mode / split
        folder.mkdir(parents=True, exist_ok=True)
        batches[split] = send_all(os.environ["AWS_WAF_URL"], run, mode, v1_requests(split))
        write_requests(folder, batches[split])
    print(f"로그를 기다린다(최대 {LOG_WAIT_SECONDS // 60}분).")
    most = collect(run, [(rows, RESULTS_V1 / mode / split / "raw-logs.jsonl") for split, rows in batches.items()])

    problems: list[str] = []
    for split, rows in batches.items():
        folder = RESULTS_V1 / mode / split
        summary = summarize(rows, most)
        summary["rateLimited"] = [row["testId"] for row in rows if row["status"] == 429]
        summary["unexpectedStatus"] = [
            row["testId"]
            for row in rows
            if "expectedStatus" in row and not row.get("blocked") and row["status"] != row["expectedStatus"]
        ]
        if mode == "block":
            summary |= compare_with_observe(rows, observed[split], blocking)
        write_requests(folder, rows)
        write_json(folder / "summary.json", summary)
        # 막힌 수와 걸린 규칙은 화면에 내지 않는다. test와 holdout의 결과를 보고 규칙을 정하지 않게 한다.
        shown = (
            "withoutResponse", "withoutLog", "rateLimited", "unexpectedStatus", "differsFromObserve", "notCompared",
        )  # fmt: skip
        counts = ", ".join(f"{key} {len(summary[key])}" for key in shown if key in summary)
        print(f"{split}: 보냄 {len(rows)}, {counts}")
        if summary["withoutLog"]:
            problems.append(f"{split}: 로그가 없는 요청이 있다. status가 400이면 ALB가 끊은 것일 수 있다.")
        if mode == "observe" and summary["blocked"]:
            problems.append(f"{split}: 모두 관측인데 막힌 요청이 있다. 관측으로 덮어쓰지 않은 규칙이 있는지 본다.")
        if summary.get("differsFromObserve"):
            problems.append(f"{split}: 관측 기록과 맞지 않는 요청이 있다. 정책이 다 켜지기 전에 보낸 것일 수 있다.")
    write_json(RESULTS_V1 / mode / "env.json", env)
    if problems:
        sys.exit("\n".join(problems))


def main() -> None:
    match sys.argv[1:]:
        case []:
            measure_v0()
        case ["v1", ("observe" | "block") as mode]:
            measure_v1(mode)
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main()
