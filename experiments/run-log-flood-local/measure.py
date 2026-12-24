"""로그 폭주 시험에서 유실, 중복, 지연을 잰다. 값의 뜻과 분모는 README.md에 있다.

저장소 루트에서 실행: DATABASE_URL=<앱의 DB> just flood-measure <서버의 기록 폴더>
DB는 읽기 전용 트랜잭션으로만 읽는다. 시험 중에도 몇 번이든 잴 수 있다.
"""

import argparse
import json
import math
import os
from array import array
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
from flood import Flood
from log_server import now_ms, read_run

EXAMPLES = 5
# 앱이 묻는 기간의 시작은 DB에 다녀온 시간만큼 흔들려 조금 앞으로 돌아가기도 한다. 앱도 1분까지는 같은 시작으로 본다.
WINDOW_SHIFT_MS = 60_000
# 시각은 1밀리초 아래를 버린다. 로그와 서버의 시각이 밀리초 단위다.
ROWS = """SELECT source_event_id, client_ip, floor(extract(epoch FROM occurred_at) * 1000)::bigint,
                 floor(extract(epoch FROM ingested_at) * 1000)::bigint,
                 floor(extract(epoch FROM grouped_at) * 1000)::bigint
          FROM waf_event
          WHERE source = 'AWS_WAF'
            AND occurred_at >= to_timestamp(%s / 1000.0) AND occurred_at < to_timestamp(%s / 1000.0)"""


@dataclass(frozen=True)
class Row:
    """waf_event의 한 줄. 시각은 모두 1970년부터의 밀리초다."""

    key: str
    client_ip: str | None
    occurred_at: int
    ingested_at: int
    grouped_at: int | None


@dataclass(frozen=True)
class Reading:
    """서버의 호출 기록에서 로그마다 몇 번 내줬는지."""

    given: array[int]
    kept: bytearray  # 앱이 그 페이지를 다 저장하고 넘어갔으면 1
    window_start: int | None  # 앱이 마지막으로 물어본 기간의 시작


def read_calls(flood: Flood, stored: Sequence[int], calls: Sequence[dict[str, Any]], read_until: int | None) -> Reading:
    """앱은 페이지를 저장한 뒤에만 그 토큰을 쓴다(AwsWafLogs). 토큰이 쓰였으면 그 페이지는 모두 DB에 있어야 한다.

    마지막 페이지에는 토큰이 없다. 앱이 끝까지 저장하고 적은 `read_until`(그 읽기를 시작한 시각)로 안다. 그보다 먼저
    준 페이지는, 저장하지 못했더라도 그 읽기에서 다시 받아 저장했어야 한다.
    """
    used = {call["token"] for call in calls if call["token"] is not None}
    given, kept = array("q", bytes(8 * flood.count)), bytearray(flood.count)
    for call in calls:
        if call["status"] != 200:
            continue
        moved_on = call["call"] in used if call["more"] else read_until is not None and call["at"] < read_until
        page = [number for number in range(call["from"], call["to"]) if stored[number] <= call["at"]]
        if len(page) != call["events"]:
            raise SystemExit(f"호출 {call['call']}의 기록이 run.json의 설정과 맞지 않는다.")
        for number in page:
            given[number] += 1
            kept[number] |= moved_on
    starts = [call["startTime"] for call in calls if call["startTime"] is not None]
    return Reading(given, kept, starts[-1] if starts else None)


def measure(
    flood: Flood, calls: Sequence[dict[str, Any]], rows: Iterable[Row], now: int, read_until: int | None
) -> dict[str, Any]:
    """`now`까지 서버에 저장된 로그가 DB에 있는지 본다. `rows`는 `calls`, `read_until`보다 뒤에 읽은 것이어야 한다."""
    stored = array("q", (flood.stored_at(number) for number in range(flood.count)))
    numbers = {bytes.fromhex(flood.key(number)): number for number in range(flood.count)}
    copies: Counter[int] = Counter()
    ingested: dict[int, int] = {}
    grouped: dict[int, int] = {}
    altered = unknown = 0
    for row in rows:
        number = numbers.get(_digest(row.key))
        if number is None:
            # 키가 다른데 IP와 시각이 이 폭주의 로그와 같으면, 같은 로그가 다른 내용으로 저장된 것이다.
            number = flood.number_of(row.client_ip, row.occurred_at)
            altered += number is not None
        if number is None:
            unknown += 1
            continue
        copies[number] += 1
        if stored[number] > now:
            continue  # 재기 시작한 뒤에 저장된 로그다. 분모에 없다.
        ingested[number] = min(row.ingested_at, ingested.get(number, row.ingested_at))
        if row.grouped_at is not None:
            grouped[number] = min(row.grouped_at, grouped.get(number, row.grouped_at))

    reading = read_calls(flood, stored, calls, read_until)
    lost: list[dict[str, Any]] = []
    unread: set[int] = set()
    for number in range(flood.count):
        if stored[number] > now or number in ingested:
            continue
        passed = reading.window_start is not None and flood.timestamp(number) < reading.window_start - WINDOW_SHIFT_MS
        # 앱은 끝까지 읽어야 기간을 옮긴다. 기간이 지나간 로그 가운데 서버가 준 것은 앱이 받고 지나간 것이다.
        if reading.kept[number] or (passed and reading.given[number]):
            reason = "givenButNotInDb"
        elif passed:
            reason = "windowPassed"
        else:
            unread.add(number)
            continue
        lost.append({"log": number, "reason": reason})
    total = sum(at <= now for at in stored)
    reasons = Counter(log["reason"] for log in lost)
    return {
        "measuredAt": now,
        "floodEnded": now >= flood.end_ms,
        "everyLogStored": total == flood.count,
        "storedLogs": total,
        "inDb": total - len(lost) - len(unread),
        "lost": len(lost),
        "lostShare": len(lost) / total if total else None,
        "lostBecause": {reason: reasons[reason] for reason in ("givenButNotInDb", "windowPassed")},
        "lostExamples": lost[:EXAMPLES],
        "notReadYet": len(unread),
        "duplicateRows": copies.total() - len(copies),
        "alteredRows": altered,
        "unknownRows": unknown,
        "collectDelaySeconds": spread([at - stored[number] for number, at in ingested.items()]),
        "groupDelaySeconds": spread([at - stored[number] for number, at in grouped.items()]),
        "backlog": backlog(flood, stored, ingested, now),
        "calls": summarize_calls(calls),
        "given": {
            "events": sum(reading.given),
            "differentLogs": sum(count > 0 for count in reading.given),
        },
    }


def backlog(flood: Flood, stored: Sequence[int], ingested: dict[int, int], now: int) -> dict[str, Any]:
    """폭주가 끝난 때까지 저장된 로그 가운데 그때 DB에 없던 것과, 그것이 다 들어오는 데 걸린 시간.

    하나라도 들어오지 않았으면 시간은 없다. 들어온 것만으로 재면 많이 잃을수록 빨리 끝난 것처럼 보인다.
    """
    end = flood.end_ms
    if now < end:
        return {"logsAtEnd": None, "drainSeconds": None, "lastLogSeconds": None}
    behind = [n for n in range(flood.count) if stored[n] <= end and ingested.get(n, end + 1) > end]
    came = [ingested[number] for number in behind if number in ingested]
    return {
        "logsAtEnd": len(behind),
        "drainSeconds": (max(came, default=end) - end) / 1000 if len(came) == len(behind) else None,
        "lastLogSeconds": (max(ingested.values()) - end) / 1000 if len(ingested) == flood.count else None,
    }


def summarize_calls(calls: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """재시도는 거절된 것과 같은 요청(같은 기간, 같은 토큰)이 다시 온 것이다. 거절된 호출마다 다음 것 하나만 센다."""
    waits = []
    refused: dict[tuple[Any, Any], int] = {}
    for call in calls:
        request = (call["startTime"], call["token"])
        if request in refused:
            waits.append(call["at"] - refused.pop(request))
        if call.get("error") == "ThrottlingException":
            refused[request] = call["at"]
    errors = Counter(call["error"] for call in calls if "error" in call)
    return {
        "total": len(calls),
        "accepted": sum(call["status"] == 200 for call in calls),
        "throttled": errors.pop("ThrottlingException", 0),
        "otherErrors": dict(errors),
        "retriesAfterThrottling": len(waits),
        "longestRetryWaitSeconds": max(waits) / 1000 if waits else None,
        "slowestBuildMs": max((call["buildMs"] for call in calls), default=None),
    }


def spread(delays: list[int]) -> dict[str, Any]:
    """백분위수는 크기순으로 세어 그 비율에 처음 닿는 값이다(nearest rank). 음수는 두 시계가 다르다는 뜻이다."""
    if not delays:
        return {"logs": 0}
    ordered = sorted(delays)
    at = {name: ordered[math.ceil(len(ordered) * share) - 1] / 1000 for name, share in (("p50", 0.5), ("p95", 0.95))}
    return {"logs": len(ordered)} | at | {"max": ordered[-1] / 1000, "negative": sum(d < 0 for d in ordered)}


def _digest(key: str) -> bytes:
    try:
        return bytes.fromhex(key)
    except ValueError:
        return b""


def read_rows(conn: psycopg.Connection[Any], flood: Flood) -> Iterator[Row]:
    """이 폭주가 만든 기간의 로그. 서버 쪽 커서로 나눠 받는다."""
    with conn.cursor(name="flood_rows") as cursor:
        cursor.itersize = 5_000
        for row in cursor.execute(ROWS, [flood.start_ms, flood.end_ms]):
            yield Row(*row)


def last_read(conn: psycopg.Connection[Any]) -> int | None:
    """앱이 끝까지 읽은 마지막 읽기를 시작한 시각. 앱은 WAF마다 한 줄을 둔다.

    앱은 처음 켤 때 아무것도 읽지 않고 `read_until`을 `started_at`과 같게 적는다. 같으면 끝까지 읽었는지 알 수 없다.
    """
    rows = conn.execute(
        """SELECT CASE WHEN read_until > started_at THEN floor(extract(epoch FROM read_until) * 1000)::bigint END
           FROM waf_log_read"""
    ).fetchall()
    if len(rows) > 1:
        raise SystemExit("waf_log_read에 WAF가 여럿이다. 이 시험에만 쓴 DB의 주소를 넣는다.")
    return rows[0][0] if rows else None


def clock_difference(conn: psycopg.Connection[Any]) -> dict[str, float]:
    """DB의 시계가 이 PC보다 얼마나 앞서는지. 왕복 시간의 절반만큼 틀릴 수 있다."""
    before = now_ms()
    row = conn.execute("SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint").fetchone()
    after = now_ms()
    assert row is not None
    return {"aheadSeconds": (row[0] - (before + after) / 2) / 1000, "roundTripSeconds": (after - before) / 1000}


def run(folder: Path, url: str) -> dict[str, Any]:
    now = now_ms()
    # 호출 기록, 앱이 읽은 데, 로그의 순서로 읽는다. 거꾸로 하면 그사이에 저장된 로그가 유실로 보인다.
    flood, calls = read_run(folder)
    with psycopg.connect(url) as conn:
        conn.read_only = True
        clock = clock_difference(conn)
        read_until = last_read(conn)
        rows = list(read_rows(conn, flood))  # 나중에 읽으면 그사이 들어온 로그까지 세어 `now`의 값에서 멀어진다.
        return measure(flood, calls, rows, now, read_until) | {"dbClock": clock}


def main() -> None:
    parser = argparse.ArgumentParser(description="로그 폭주 시험의 유실, 중복, 지연을 잰다.")
    parser.add_argument("folder", type=Path, help="log_server.py가 남긴 폴더")
    folder = parser.parse_args().folder
    url = os.environ.get("DATABASE_URL")
    if not url:
        raise SystemExit("DATABASE_URL에 앱이 쓰는 DB의 주소(postgresql://...)를 넣는다.")
    report = json.dumps(run(folder, url), indent=2) + "\n"
    (folder / "report.json").write_text(report, encoding="utf-8", newline="\n")
    print(report, end="")


if __name__ == "__main__":
    main()
