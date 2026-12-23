"""AWS WAF의 규칙이 모두 관측(Count)일 때 요청 세트 v0를 보내, 요청마다 걸린 규칙과 로그가 늦는 정도를 잰다.

정상 요청에 걸린 규칙 목록(policies/aws-managed-normal-request-rules.json)은 이 기록에서 만든다
(just normal-request-rules).
미니 스택이 떠 있어야 한다. AWS에는 조회만 보낸다. 저장소 루트에서 실행:
  just aws-measure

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
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
RESULTS = Path(__file__).parent / "results"
LOG_POLL_SECONDS = 15
LOG_WAIT_SECONDS = 20 * 60  # control-plane이 기다리는 시간(max-log-wait 15분)보다 길게 본다.
CLOCK_MARGIN_MS = 5 * 60 * 1000
MAX_QUERY_FAILURES = 5  # 이어서 이만큼 실패하면 로그인이 끝났거나 권한이 없는 것으로 본다.
EXAMPLE_ACCOUNT = "111122223333"  # AWS 문서의 예시 계정


def load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclass가 모듈을 찾을 때 쓴다.
    spec.loader.exec_module(module)
    return module


generate = load("generate", ROOT / "waf" / "requests" / "generate.py")


def aws(profile: str, *args: str) -> Any:
    done = subprocess.run(
        ["aws", *args, "--region", os.environ["AWS_WAF_REGION"], "--profile", profile, "--output", "json"],
        capture_output=True,
        env={**os.environ, "AWS_PAGER": "", "AWS_CLI_OUTPUT_ENCODING": "UTF-8"},
    )
    if done.returncode != 0:
        raise RuntimeError(done.stderr.decode("utf-8", "replace").strip())
    return json.loads(done.stdout.decode("utf-8"))


def observed_groups(web_acl: dict[str, Any]) -> dict[str, str]:
    """관리형 규칙 그룹의 버전. 관측이 아닌 규칙이 있으면 멈춘다. 막힌 요청의 로그에는 걸린 규칙이 다 남지 않는다."""
    groups: dict[str, str] = {}
    for rule in web_acl["Rules"]:
        group = rule["Statement"].get("ManagedRuleGroupStatement")
        if group is None:
            continue
        overrides = group.get("RuleActionOverrides", [])
        if not overrides:
            sys.exit(f"{group['Name']}에 관측으로 덮어쓴 규칙이 없다. 모두 AWS의 기본 동작(대부분 차단)으로 돈다.")
        blocking = [o["Name"] for o in overrides if "Count" not in o["ActionToUse"]]
        if blocking:
            sys.exit(f"관측이 아닌 규칙이 있다: {', '.join(blocking)}. 처음 정책으로 되돌린 뒤에 잰다.")
        groups[group["Name"]] = group["Version"]
    return groups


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


def send_all(url: str, run: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name, label, _, _, requests in generate.build_sets():
        for index, request in enumerate(requests, start=1):
            test_id = generate.test_id(name, index)
            sent = generate.to_test(name, index, request)["stages"][0]["input"]
            body = base64.b64decode(sent["encoded_data"]) if "encoded_data" in sent else None
            if "data" in sent:
                body = sent["data"].encode()
            headers = {**sent["headers"], generate.TEST_ID_HEADER: f"{run}-{test_id}"}
            started = time.time()
            status = send_one(url, request.method, request.uri, headers, body)
            rows.append(
                {
                    "run": "observe",
                    "testId": test_id,
                    "label": label,
                    "category": request.category,
                    "point": request.point,
                    "status": status,
                    "sentAtMs": int(started * 1000),
                    "durationMs": round((time.time() - started) * 1000),
                }
            )
    return rows


def matched(record: dict[str, Any]) -> dict[str, Any]:
    """막혔는지와 걸린 규칙. control-plane의 파서(AwsWafLogParser)와 같은 필드를 본다."""
    rules = list(record.get("nonTerminatingMatchingRules") or [])
    for group in record.get("ruleGroupList") or []:
        rules += group.get("nonTerminatingMatchingRules") or []
        rules += [group["terminatingRule"]] if group.get("terminatingRule") else []
    return {"blocked": record["action"] != "ALLOW", "rules": sorted({rule["ruleId"] for rule in rules})}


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


def collect(rows: list[dict[str, Any]], run: str, raw: Path) -> int:
    """로그를 찾아 rows에 붙인다. 로그 이벤트 하나에 든 기록의 최대 수를 돌려준다.

    조회가 한두 번 실패해도 보낸 기록을 버리지 않게 다음 간격에 다시 읽는다.
    """
    by_id = {f"{run}-{row['testId']}": row for row in rows}
    seen: set[str] = set()
    most = 0
    failures = 0
    deadline = time.time() + LOG_WAIT_SECONDS
    with raw.open("w", encoding="utf-8", newline="\n") as out:
        while True:
            try:
                found = query_logs(rows[0]["sentAtMs"] - CLOCK_MARGIN_MS)
                failures = 0
            except RuntimeError as e:
                found = []
                failures += 1
                print(f"  로그를 읽지 못했다({failures}번째): {e}")
            now = int(time.time() * 1000)
            for event in found:
                records = [line for line in event["message"].splitlines() if line.strip()]
                if event["eventId"] in seen:
                    continue
                seen.add(event["eventId"])
                most = max(most, len(records))
                for line in records:
                    record = json.loads(line)
                    row = by_id.get(test_id_of(record))
                    if row is None:
                        continue  # 상태 검사나 표지 요청
                    out.write(re.sub(r"(?<!\d)\d{12}(?!\d)", EXAMPLE_ACCOUNT, line) + "\n")
                    row["logRecords"] = row.get("logRecords", 0) + 1
                    row.update(matched(record))
                    row["logIngestedAfterMs"] = event["ingestionTime"] - row["sentAtMs"]
                    row["logSeenAfterMs"] = now - row["sentAtMs"]
            missing = sum("logRecords" not in row for row in rows)
            print(f"  로그 {len(rows) - missing}/{len(rows)}건")
            if missing == 0 or failures >= MAX_QUERY_FAILURES or time.time() > deadline:
                return most
            time.sleep(LOG_POLL_SECONDS)


def spread(rows: list[dict[str, Any]], key: str) -> dict[str, float] | None:
    values = [row[key] / 1000 for row in rows if key in row]
    if not values:
        return None
    return {"min": round(min(values), 1), "median": round(statistics.median(values), 1), "max": round(max(values), 1)}


def write_requests(rows: list[dict[str, Any]]) -> None:
    with (RESULTS / "requests.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def write_json(name: str, value: object) -> None:
    text = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    (RESULTS / name).write_text(text, encoding="utf-8", newline="\n")


def main() -> None:
    web_acl = aws(
        os.environ["AWS_WAF_EXECUTOR_PROFILE"], "wafv2", "get-web-acl", "--scope", "REGIONAL",
        "--name", os.environ["AWS_WAF_WEB_ACL_NAME"], "--id", os.environ["AWS_WAF_WEB_ACL_ID"],
    )["WebACL"]  # fmt: skip
    groups = observed_groups(web_acl)
    query_logs(int(time.time() * 1000))  # 로그를 읽을 권한이 없으면 보내기 전에 멈춘다.
    manifest = json.loads((ROOT / "waf/requests/generated/manifest.json").read_text(encoding="utf-8"))

    RESULTS.mkdir(exist_ok=True)
    run = uuid.uuid4().hex
    print("요청 세트를 보낸다.")
    rows = send_all(os.environ["AWS_WAF_URL"], run)
    write_requests(rows)  # 로그를 기다리는 동안 응답 코드를 볼 수 있게 먼저 남긴다.
    print(f"로그를 기다린다(최대 {LOG_WAIT_SECONDS // 60}분).")
    most = collect(rows, run, RESULTS / "raw-logs.jsonl")

    without_log = [row["testId"] for row in rows if "logRecords" not in row]
    summary = {
        "sent": len(rows),
        "sendSeconds": round((rows[-1]["sentAtMs"] - rows[0]["sentAtMs"] + rows[-1]["durationMs"]) / 1000, 1),
        "withoutResponse": [row["testId"] for row in rows if row["status"] is None],
        "withoutLog": without_log,
        "moreThanOneLog": [row["testId"] for row in rows if row.get("logRecords", 0) > 1],
        "blocked": [row["testId"] for row in rows if row.get("blocked")],
        "maxRecordsPerLogEvent": most,
        "logIngestedAfterSeconds": spread(rows, "logIngestedAfterMs"),
        "logSeenAfterSeconds": spread(rows, "logSeenAfterMs"),
    }
    env = {
        "kind": "aws-mini-stack",
        "note": "미니 스택에서 한 번 잰 동작 확인. 성능·탐지 수치로 쓰지 않는다.",
        "date": datetime.now(UTC).date().isoformat(),
        "region": os.environ["AWS_WAF_REGION"],
        "sentThrough": "SSM port forwarding",
        "logPollSeconds": LOG_POLL_SECONDS,
        "managedRuleGroups": groups,
        "requestSet": f"{generate.VERSION} seed {generate.SEED}",
        "requestSetSha256": {s["name"]: s["sha256"] for s in manifest["sets"]},
        "juiceShop": manifest["target_app"],
    }
    write_requests(rows)
    write_json("summary.json", summary)
    write_json("env.json", env)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if without_log:
        sys.exit(
            "로그가 없는 요청이 있다. 재검증은 모든 요청의 로그가 있어야 끝나므로, 원인을 찾기 전에는 승인하지 않는다."
        )
    if summary["blocked"]:
        sys.exit("모두 관측인데 막힌 요청이 있다. 관측으로 덮어쓰지 않은 규칙이 있는지 본다.")


if __name__ == "__main__":
    main()
