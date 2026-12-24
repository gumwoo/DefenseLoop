"""로그 폭주 시험 도구가 맞게 흉내 내고 맞게 재는지 본다. 여기서 나오는 수는 앱의 시험 결과가 아니다.

저장소 루트에서 실행: just flood-check (DB를 띄우는 시험이 있어 Docker가 필요하다)
시계를 손으로 돌리므로 10분짜리 폭주도 기다리지 않는다.
"""

import json
import sys
import threading
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from typing import Any

import measure
import psycopg
import pytest
from flood import SQLI_GROUP, Flood
from log_server import LOG_GROUP, TARGET, Limits, LogGroup, LogServer, now_ms, read_run, start_run, writer
from measure import Row

sys.path.insert(0, str(Path(__file__).parents[2] / "services/agent/tests"))
from postgres import migrated_database

START = 1_800_000_000_000
SECOND, MINUTE = 1_000, 60_000
SMALL = Flood(seed=7, start_ms=START, seconds=60)  # 12,000건


@dataclass
class Clock:
    now: int

    def __call__(self) -> int:
        return self.now


class Reader:
    """앱(AwsWafLogs, WafLogWatch)이 읽는 순서를 흉내 낸 것이지 앱이 아니다. 호출 하나에 `call_ms`가 걸린다고 친다."""

    def __init__(
        self,
        flood: Flood,
        limits: Limits | None = None,
        *,
        started: int | None = None,
        call_ms: int = 200,
        overlap: int = 15 * MINUTE,
        skew: int = 5 * MINUTE,
    ) -> None:
        self.flood = flood
        self.clock = Clock(flood.start_ms - MINUTE if started is None else started)
        self.calls: list[dict[str, Any]] = []
        self.rows: dict[str, Row] = {}
        self._group = LogGroup(flood, limits or Limits(), self.clock, self.calls.append)
        self._call_ms, self._overlap, self._skew = call_ms, overlap, skew
        self._started_at = self._read_until = self.clock.now
        self._reading_since: int | None = None
        self._request: dict[str, Any] | None = None

    def cycle(self, broken: str | None = None) -> None:
        """30초까지 읽고 1분 쉰다. 다 읽지 못했거나 거절됐으면 다음에 그 자리부터 읽는다.

        `broken`을 주면 마지막 페이지를 저장하지 못한다. restart는 앱이 다시 켜져 읽던 자리도 잊은 것이다.
        """
        now = self.clock.now
        since = self._reading_since = now if self._reading_since is None else self._reading_since
        start = max(self._started_at, self._read_until - self._overlap) - self._skew
        if self._request is None or abs(start - self._request["startTime"]) > MINUTE:
            self._request = {"logGroupName": LOG_GROUP, "startTime": start}
        while self._request is not None and self.clock.now - now < 30 * SECOND:
            reply = self._group.answer(self._request)
            self.clock.now += self._call_ms
            if reply.status != 200:
                break
            if broken and "nextToken" not in reply.body:
                if broken == "restart":
                    self._reading_since = self._request = None
                break
            for event in reply.body["events"]:
                self._store(event["message"])
            if "nextToken" in reply.body:
                self._request = self._request | {"nextToken": reply.body["nextToken"]}
            else:
                self._read_until, self._reading_since, self._request = since, None, None
        self.clock.now += MINUTE

    def _store(self, message: str) -> None:
        key = sha256(message.encode()).hexdigest()
        if key not in self.rows:
            record = json.loads(message)
            self.rows[key] = Row(key, record["httpRequest"]["clientIp"], record["timestamp"], self.clock.now, None)

    def read_until(self, ms: int) -> None:
        while self.clock.now < ms:
            self.cycle()

    def report(self, rows: list[Row] | None = None) -> dict[str, Any]:
        rows = list(self.rows.values()) if rows is None else rows
        return measure.measure(self.flood, self.calls, rows, self.clock.now, self.last_read())

    def last_read(self) -> int | None:
        return self._read_until if self._read_until > self._started_at else None


@pytest.fixture(scope="module")
def finished() -> Reader:
    """작은 폭주를 끝까지 읽은 것. 고치지 않고 함께 쓴다."""
    reader = Reader(SMALL)
    reader.read_until(SMALL.end_ms + 4 * MINUTE)
    return reader


def group(clock: Clock, limits: Limits | None = None, flood: Flood = SMALL) -> LogGroup:
    return LogGroup(flood, limits or Limits(), clock, lambda call: None)


def ask(**more: Any) -> dict[str, Any]:
    return {"logGroupName": LOG_GROUP, "startTime": START} | more


def pages(source: LogGroup, clock: Clock) -> Iterator[dict[str, Any]]:
    """한도에 걸리지 않게 천천히 끝까지 읽는다."""
    request = ask()
    while True:
        reply = source.answer(request)
        assert reply.status == 200
        yield reply.body
        if "nextToken" not in reply.body:
            return
        request["nextToken"] = reply.body["nextToken"]
        clock.now += 100


# ---- 로그 생성기


def test_same_settings_make_the_same_logs() -> None:
    again = Flood(seed=7, start_ms=START, seconds=60)
    other = replace(SMALL, seed=8)
    some = range(0, SMALL.count, 97)
    assert [again.message(n) for n in some] == [SMALL.message(n) for n in some]
    assert [again.stored_at(n) for n in some] == [SMALL.stored_at(n) for n in some]
    assert all(other.message(n) != SMALL.message(n) for n in some)


def test_logs_come_at_the_asked_rate_and_size() -> None:
    full = Flood(seed=1, start_ms=START)
    assert full.count == 120_000
    assert (full.timestamp(0), full.timestamp(200), full.timestamp(119_999)) == (START, START + 1000, full.end_ms - 5)
    assert [full.first_from(START + ms) for ms in (-1, 0, 1, 5, 6)] == [0, 0, 1, 1, 2]
    assert full.first_from(full.end_ms) == full.count
    sizes = [len(SMALL.message(n).encode()) for n in range(SMALL.count)]
    assert sum(sizes) / len(sizes) == pytest.approx(SMALL.record_bytes, rel=0.005)
    delays = [SMALL.stored_at(n) - SMALL.timestamp(n) for n in range(SMALL.count)]
    assert SMALL.min_delay_ms <= min(delays) and max(delays) <= SMALL.max_delay_ms


def test_records_have_the_fields_the_app_reads() -> None:
    """앱의 파서로 직접 읽어 본 것은 README.md에 있다. 여기서는 파서가 보는 자리와 IP로 번호를 찾는 것만 본다."""
    seen: Counter[tuple[str, ...]] = Counter()
    for number in range(2_000):
        message = SMALL.message(number)
        record = json.loads(message)
        assert "\n" not in message and message == message.strip() and "@" not in message
        assert record["timestamp"] == SMALL.timestamp(number)
        assert SMALL.number_of(record["httpRequest"]["clientIp"], record["timestamp"]) == number
        ended = [g["terminatingRule"]["ruleId"] for g in record["ruleGroupList"] if g["terminatingRule"]]
        counted = [rule["ruleId"] for g in record["ruleGroupList"] for rule in g["nonTerminatingMatchingRules"]]
        seen[record["action"], record["terminatingRuleId"], record["terminatingRuleType"], *ended, *counted] += 1
    assert {kind: count / 2_000 for kind, count in seen.items()} == pytest.approx(
        {
            ("ALLOW", "Default_Action", "REGULAR"): 0.5,
            ("ALLOW", "Default_Action", "REGULAR", "SQLi_BODY"): 0.3,
            ("BLOCK", SQLI_GROUP, "MANAGED_RULE_GROUP", "SQLi_QUERYARGUMENTS"): 0.2,
        },
        abs=0.05,
    )
    assert SMALL.number_of("10.0.0.1", SMALL.timestamp(2)) is None
    assert SMALL.number_of(None, START) is None


@pytest.mark.parametrize(
    "wrong",
    [{"record_bytes": 100}, {"late_share": 1.5}, {"min_delay_ms": 30_000}, {"per_second": 0}, {"seconds": 100_000}],
)
def test_settings_that_cannot_be_kept_are_refused(wrong: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        replace(SMALL, **wrong)


# ---- 가짜 서버


def test_pages_stop_at_the_size_and_count_limits() -> None:
    clock = Clock(SMALL.end_ms + MINUTE)
    sizes = [
        sum(len(e["message"].encode()) + 26 for e in page["events"]) for page in pages(group(clock, Limits()), clock)
    ]
    assert len(sizes) > 2 and max(sizes) <= 1_048_576
    # 다음 로그까지 넣으면 넘칠 때만 자른다. 가장 큰 로그는 2,369바이트다.
    assert min(sizes[:-1]) > 1_048_576 - 2_369 - 26

    few = [len(page["events"]) for page in pages(group(clock, Limits(page_events=100)), clock)]
    assert set(few) == {100} and len(few) == 120
    # 한 건이 한도보다 커도 한 건은 준다. 그러지 않으면 끝나지 않는다.
    one = group(clock, Limits(page_bytes=10)).answer(ask())
    assert len(one.body["events"]) == 1


def test_eleventh_call_in_a_second_is_refused_until_the_second_passes() -> None:
    clock = Clock(SMALL.end_ms)
    source = group(clock)
    for _ in range(10):
        clock.now += 50
        assert source.answer(ask(limit=1)).status == 200
    refused = source.answer(ask(limit=1))
    assert (refused.status, refused.body["__type"]) == (400, "ThrottlingException")
    first_accepted = SMALL.end_ms + 50
    clock.now = first_accepted + 999
    assert source.answer(ask(limit=1)).status == 400
    clock.now = first_accepted + 1000
    assert source.answer(ask(limit=1)).status == 200  # 거절된 호출은 한도를 쓰지 않는다.
    assert source.answer(ask(limit=1)).status == 400


def test_empty_pages_still_lead_to_every_log() -> None:
    clock = Clock(SMALL.end_ms + MINUTE)
    read = list(pages(group(clock, Limits(empty_every=2)), clock))
    empty = [page for page in read if not page["events"]]
    assert empty and all("nextToken" in page for page in empty)
    assert [e["eventId"] for page in read for e in page["events"]] == [f"{n:056d}" for n in range(SMALL.count)]


def test_a_log_is_seen_only_after_it_is_stored_and_late_ones_appear_behind() -> None:
    flood = replace(SMALL, late_share=0.05, late_ms=5 * MINUTE)
    late = [n for n in range(flood.count) if flood.stored_at(n) - flood.timestamp(n) > flood.max_delay_ms]
    assert 0.04 < len(late) / flood.count < 0.06
    clock = Clock(flood.end_ms)
    source = group(clock, flood=flood)
    request = ask()
    seen: set[int] = set()
    previous = -1
    while True:
        body = source.answer(request).body
        for event in body["events"]:
            assert event["ingestionTime"] <= clock.now and int(event["eventId"]) > previous
            previous = int(event["eventId"])
            seen.add(previous)
        if "nextToken" not in body:
            break
        request["nextToken"] = body["nextToken"]
        clock.now += SECOND
    waiting = [n for n in late if n not in seen]
    assert waiting and min(waiting) < max(seen)
    # 이미 지나온 자리라 처음부터 다시 읽어야 보인다.
    clock.now = flood.end_ms + 6 * MINUTE
    assert sum(len(page["events"]) for page in pages(source, clock)) == flood.count


def test_period_is_inclusive_and_limit_is_kept() -> None:
    source = group(Clock(SMALL.end_ms + MINUTE))
    period = ask(startTime=SMALL.timestamp(10), endTime=SMALL.timestamp(12))
    assert [int(e["eventId"]) for e in source.answer(period).body["events"]] == [10, 11, 12]
    first = source.answer(period | {"limit": 2}).body
    assert [int(e["eventId"]) for e in first["events"]] == [10, 11]
    rest = source.answer(period | {"nextToken": first["nextToken"]}).body
    assert [int(e["eventId"]) for e in rest["events"]] == [12] and "nextToken" not in rest


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"filterPattern": "ERROR"}, "InvalidParameterException"),
        ({"logGroupName": "aws-waf-logs-other"}, "ResourceNotFoundException"),
        ({"startTime": "yesterday"}, "InvalidParameterException"),
        ({"limit": 0}, "InvalidParameterException"),
        ({"nextToken": "made-up"}, "InvalidParameterException"),
        ({"startTime": START + 1, "nextToken": "issued"}, "InvalidParameterException"),
    ],
)
def test_requests_it_cannot_answer_truthfully_are_refused(change: dict[str, Any], code: str) -> None:
    source = group(Clock(SMALL.end_ms))
    token = source.answer(ask()).body["nextToken"]
    change = {name: token if value == "issued" else value for name, value in change.items()}
    reply = source.answer(ask() | change)
    assert (reply.status, reply.body["__type"]) == (400, code)


def test_token_expires_after_a_day() -> None:
    clock = Clock(SMALL.end_ms)
    source = group(clock)
    token = source.answer(ask()).body["nextToken"]
    clock.now += 24 * 60 * MINUTE
    assert source.answer(ask(nextToken=token)).status == 200
    clock.now += 1
    assert source.answer(ask(nextToken=token)).body["__type"] == "InvalidParameterException"


def test_answers_over_http_and_keeps_no_credentials(tmp_path: Path) -> None:
    flood = Flood(seed=1, start_ms=now_ms() - 10 * MINUTE, seconds=1)
    with LogServer(0, answer_ms=300) as server, start_run(tmp_path / "run", flood, Limits(calls_per_second=1)) as calls:
        server.group = LogGroup(flood, Limits(calls_per_second=1), now_ms, writer(calls))
        assert server.server_address[0] == "127.0.0.1"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/"
        asked = now_ms()
        status, kind, body = post(url, {"logGroupName": LOG_GROUP, "startTime": 0})
        assert now_ms() - asked >= 290
        assert (status, kind) == (200, "application/x-amz-json-1.1")
        assert set(body) == {"events", "searchedLogStreams"} and len(body["events"]) == flood.count
        assert set(body["events"][0]) == {"logStreamName", "timestamp", "message", "ingestionTime", "eventId"}
        assert body["events"][3]["message"] == flood.message(3)
        assert post(url, {"logGroupName": LOG_GROUP})[::2] == (
            400,
            {"__type": "ThrottlingException", "message": "Rate exceeded"},
        )
        assert post(url, {}, target="Logs_20140328.PutLogEvents")[0] == 404
        assert post(url, [])[0] == 400
        # 서버가 도는 중에 재도 지금까지의 호출이 다 보인다.
        assert [call["status"] for call in read_run(tmp_path / "run")[1]] == [200, 400]
        server.shutdown()
    kept = "".join(path.read_text(encoding="utf-8") for path in (tmp_path / "run").iterdir())
    assert "SECRET" not in kept and "Authorization" not in kept
    with pytest.raises(FileExistsError):  # 앞 시험의 기록에 이어 쓰지 않는다.
        start_run(tmp_path / "run", flood, Limits())


def post(url: str, body: Any, target: str = TARGET) -> tuple[int, str, Any]:
    headers = {
        "Content-Type": "application/x-amz-json-1.1",
        "X-Amz-Target": target,
        "Authorization": "AWS4-HMAC-SHA256 Credential=SECRET-ID",
        "X-Amz-Security-Token": "SECRET-TOKEN",
    }
    request = urllib.request.Request(url, json.dumps(body).encode(), headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.headers["Content-Type"], json.load(response)
    except urllib.error.HTTPError as error:
        with error:
            return error.code, error.headers["Content-Type"], json.load(error)


# ---- 측정 도구


def test_nothing_is_lost_when_everything_was_read(finished: Reader) -> None:
    report = finished.report()
    assert report["everyLogStored"] and report["storedLogs"] == report["inDb"] == SMALL.count
    assert (report["lost"], report["notReadYet"], report["duplicateRows"], report["unknownRows"]) == (0, 0, 0, 0)
    assert report["given"]["differentLogs"] == SMALL.count
    # 앱은 같은 로그를 주기마다 다시 받는다. DB의 중복이 아니다.
    assert report["given"]["events"] > SMALL.count
    delays = sorted(row.ingested_at - SMALL.stored_at(n) for n, row in numbered(finished))
    assert report["collectDelaySeconds"] == {
        "logs": 12_000,
        "p50": delays[5_999] / 1000,
        "p95": delays[11_399] / 1000,
        "max": delays[-1] / 1000,
        "negative": 0,
    }
    assert report["groupDelaySeconds"] == {"logs": 0}


def numbered(reader: Reader) -> list[tuple[int, Row]]:
    found = []
    for row in reader.rows.values():
        number = reader.flood.number_of(row.client_ip, row.occurred_at)
        assert number is not None
        found.append((number, row))
    return found


def test_finds_exactly_the_logs_removed_and_doubled(finished: Reader) -> None:
    rows = dict(numbered(finished))
    removed = [0, 6_000, 11_999]
    changed = replace(rows[100], key="0" * 64)  # 같은 로그가 다른 바이트로 한 번 더 저장된 것
    moved = replace(rows.pop(200), key="1" * 64)  # 다른 바이트로만 저장된 것
    stranger = Row("2" * 64, "192.0.2.1", START, START, None)
    tampered = [row for number, row in rows.items() if number not in removed]

    report = finished.report([*tampered, changed, moved, stranger])

    assert report["lost"] == 3 and report["lostShare"] == 3 / 12_000
    assert report["lostBecause"] == {"givenButNotInDb": 3, "windowPassed": 0}
    assert [log["log"] for log in report["lostExamples"]] == removed
    assert (report["duplicateRows"], report["alteredRows"], report["unknownRows"]) == (1, 2, 1)
    assert (report["inDb"], report["notReadYet"]) == (11_997, 0)


def test_slow_reading_is_told_apart_from_loss() -> None:
    reader = Reader(SMALL, call_ms=8 * SECOND)  # 한 번에 네 페이지밖에 읽지 못한다.
    reader.read_until(SMALL.end_ms + 30 * SECOND)
    behind = reader.report()
    assert behind["everyLogStored"] and behind["lost"] == 0 and behind["notReadYet"] > 0
    assert behind["inDb"] + behind["notReadYet"] == SMALL.count
    assert behind["given"]["differentLogs"] == behind["inDb"]
    assert behind["backlog"]["logsAtEnd"] > 0 and behind["backlog"]["drainSeconds"] is None

    reader.read_until(SMALL.end_ms + 30 * MINUTE)
    done = reader.report()
    assert (done["inDb"], done["lost"], done["notReadYet"]) == (SMALL.count, 0, 0)
    end = SMALL.end_ms
    late = [r.ingested_at for n, r in numbered(reader) if SMALL.stored_at(n) <= end and r.ingested_at > end]
    assert done["backlog"] == {
        "logsAtEnd": len(late),
        "drainSeconds": (max(late) - end) / 1000,
        "lastLogSeconds": (max(r.ingested_at for r in reader.rows.values()) - end) / 1000,
    }
    assert done["backlog"]["drainSeconds"] > 60

    # 밀린 로그를 하나라도 잃었으면 다 들어온 때가 없다.
    kept = [row for row in reader.rows.values() if row.ingested_at != max(late)]
    less = reader.report(kept)
    assert less["lost"] > 0 and less["notReadYet"] == 0
    assert less["backlog"] == {"logsAtEnd": len(late), "drainSeconds": None, "lastLogSeconds": None}


def test_a_page_the_app_has_not_finished_is_not_loss() -> None:
    """서버가 준 것만으로는 유실이라 하지 않는다. 앱이 아직 저장하는 중일 수 있다."""
    clock = Clock(SMALL.end_ms)
    calls: list[dict[str, Any]] = []
    source = LogGroup(SMALL, Limits(calls_per_second=1), clock, calls.append)
    first = source.answer(ask()).body
    waiting = measure.measure(SMALL, calls, [], clock.now, None)
    assert (waiting["lost"], waiting["given"]["events"]) == (0, len(first["events"]))

    # 다음 페이지를 물었으면 첫 페이지는 다 저장했다고 말한 것이다. 두 번째 물음이 거절돼도 같다.
    assert source.answer(ask(nextToken=first["nextToken"])).status == 400
    moved_on = measure.measure(SMALL, calls, [], clock.now, None)
    assert moved_on["lost"] == moved_on["lostBecause"]["givenButNotInDb"] == len(first["events"])


@pytest.mark.parametrize("broken", ["restart", "timeout"])
@pytest.mark.parametrize("seconds", [1, 60])  # 한 페이지로 끝나는 것과 여러 페이지인 것
def test_a_last_page_the_app_could_not_store_is_not_loss(seconds: int, broken: str) -> None:
    flood = replace(SMALL, seconds=seconds)
    reader = Reader(flood, started=flood.end_ms + MINUTE, call_ms=2 * SECOND)
    reader.cycle(broken)
    while reader.calls[-1]["more"]:
        reader.cycle(broken)
    reader.cycle(broken)  # 다시 물었지만 아직 끝까지 저장하지 못했다.
    waiting = reader.report()
    assert waiting["lost"] == 0 and waiting["notReadYet"] == flood.count - len(reader.rows) > 0

    reader.read_until(reader.clock.now + 5 * MINUTE)
    done = reader.report()
    assert (done["inDb"], done["lost"], done["notReadYet"]) == (flood.count, 0, 0)


def test_measuring_during_the_flood_counts_only_what_is_stored() -> None:
    reader = Reader(SMALL, call_ms=100)
    reader.cycle()
    reader.cycle()
    reader.cycle("timeout")  # 앞의 읽기는 끝냈고, 폭주가 막 끝난 지금 읽는 마지막 페이지는 저장하지 못했다.
    assert reader.last_read() is not None
    whole = reader.report()
    assert whole["lost"] == 0 and whole["notReadYet"] == SMALL.count - len(reader.rows) > 0

    end = SMALL.end_ms
    rows = dict(numbered(reader))
    stored = [n for n in range(SMALL.count) if SMALL.stored_at(n) <= end]
    in_db = [n for n in stored if n in rows]
    assert 0 < len(in_db) < len(stored) < SMALL.count and len(rows) > len(in_db)
    now = measure.measure(SMALL, reader.calls, list(rows.values()), end, reader.last_read())
    assert (now["floodEnded"], now["everyLogStored"]) == (True, False)  # 저장되기까지 시간이 걸린다.
    assert (now["storedLogs"], now["inDb"], now["lost"]) == (len(stored), len(in_db), 0)
    assert now["collectDelaySeconds"]["logs"] == len(in_db)

    del rows[in_db[0]]
    before = measure.measure(SMALL, reader.calls, list(rows.values()), end - 1, reader.last_read())
    assert before["lost"] == 1 and before["lostShare"] == 1 / before["storedLogs"]
    assert not before["floodEnded"] and set(before["backlog"].values()) == {None}


def test_logs_that_came_after_the_window_passed_are_loss() -> None:
    flood = replace(SMALL, seconds=15, late_share=0.05, late_ms=10 * MINUTE)
    whole = Reader(flood)
    whole.read_until(flood.end_ms + 14 * MINUTE)
    report = whole.report()
    assert (report["inDb"], report["lost"], report["notReadYet"]) == (flood.count, 0, 0)

    careless = Reader(flood, overlap=0, skew=0)  # 다시 읽지 않는 앱
    careless.read_until(flood.end_ms + 14 * MINUTE)
    report = careless.report()
    assert report["lost"] == flood.count - len(careless.rows) > 0
    assert report["lostBecause"] == {"givenButNotInDb": 0, "windowPassed": report["lost"]}
    # 앱이 받고도 저장하지 않은 것은, 기간이 지나갔어도 늦게 온 로그와 이유가 다르다.
    refused = careless.report(list(careless.rows.values())[1:])
    assert refused["lostBecause"] == {"givenButNotInDb": 1, "windowPassed": report["lost"]}


def test_the_edge_of_the_window_is_not_loss() -> None:
    """기간의 시작은 앱이 물을 때마다 조금씩 다르다. 다음 물음이 더 앞에서 시작하면 들어올 로그다."""
    clock = Clock(SMALL.end_ms + MINUTE)
    calls: list[dict[str, Any]] = []
    source = LogGroup(SMALL, Limits(), clock, calls.append)
    source.answer(ask(startTime=START + 150))  # 0번부터 29번까지는 주지 않았다.
    assert measure.measure(SMALL, calls, [], clock.now, None)["lost"] == 0

    source.answer(ask(startTime=START + MINUTE + 300))  # 59번까지는 기간이 1분 넘게 지나갔다.
    passed = measure.measure(SMALL, calls, [], clock.now, None)
    assert passed["lostBecause"] == {"givenButNotInDb": 30, "windowPassed": 30}


def test_counts_refused_calls_and_their_retries() -> None:
    reader = Reader(SMALL, call_ms=20)  # 1초에 50번까지 부를 수 있는 속도라 한도에 걸린다.
    reader.read_until(SMALL.end_ms + 20 * MINUTE)
    report = reader.report()
    calls = report["calls"]
    assert calls["throttled"] > 0 and calls["accepted"] + calls["throttled"] == calls["total"] == len(reader.calls)
    # 앱은 거절되면 다음 주기에 같은 자리부터 다시 묻는다.
    assert calls["retriesAfterThrottling"] in (calls["throttled"], calls["throttled"] - 1)
    assert calls["longestRetryWaitSeconds"] == pytest.approx(60, abs=0.1)
    assert (calls["otherErrors"], report["lost"], report["notReadYet"]) == ({}, 0, 0)

    again = [
        {"startTime": 0, "token": None, "at": at, "status": 400, "error": "ThrottlingException", "buildMs": 0}
        for at in (0, 7_000, 10_000)
    ]
    waits = measure.summarize_calls(again)
    assert (waits["retriesAfterThrottling"], waits["longestRetryWaitSeconds"]) == (2, 7)


def test_the_whole_flood_comes_out_once_and_is_measured() -> None:
    """초당 200건을 10분, 12만 건. 서버에서 끝까지 읽어 빠진 것과 겹친 것이 없는지, 그 규모에서도 측정이 맞는지 본다."""
    flood = Flood(seed=1, start_ms=START)
    clock = Clock(flood.end_ms + MINUTE)
    calls: list[dict[str, Any]] = []
    source = LogGroup(flood, Limits(), clock, calls.append)
    rows, request_ids, size = [], set(), 0
    for page in pages(source, clock):
        for event in page["events"]:
            http = json.loads(event["message"])["httpRequest"]
            request_ids.add(http["requestId"])
            size += len(event["message"].encode())
            key = sha256(event["message"].encode()).hexdigest()
            rows.append(Row(key, http["clientIp"], event["timestamp"], clock.now, clock.now))
    assert len(rows) == len(request_ids) == 120_000
    assert size / 120_000 == pytest.approx(2_119, rel=0.005)
    clock.now += MINUTE  # 앱이 다음 주기도 끝까지 읽었다.

    whole = measure.measure(flood, calls, rows, clock.now, clock.now)
    assert (whole["storedLogs"], whole["inDb"], whole["lost"], whole["duplicateRows"]) == (120_000, 120_000, 0, 0)
    assert whole["groupDelaySeconds"]["logs"] == 120_000

    less = measure.measure(flood, calls, [*rows[1:], replace(rows[5], key="0" * 64)], clock.now, clock.now)
    assert (less["lost"], less["lostExamples"][0]["log"], less["duplicateRows"]) == (1, 0, 1)


# ---- 파일과 DB


def test_reads_the_app_database_without_writing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    flood = Flood(seed=3, start_ms=now_ms() - 10 * MINUTE, seconds=5)
    with start_run(tmp_path / "run", flood, Limits()) as file:
        source = LogGroup(flood, Limits(page_events=400), now_ms, writer(file))
        first = source.answer(ask(startTime=flood.start_ms)).body
        rest = source.answer(ask(startTime=flood.start_ms, nextToken=first["nextToken"])).body
        more = source.answer(ask(startTime=flood.start_ms, nextToken=rest["nextToken"])).body
        assert "nextToken" not in more
        file.write('{"call": 4, "at"')  # 서버가 쓰는 중인 줄
    with migrated_database() as url:
        with psycopg.connect(url) as conn:
            for number in range(flood.count - 1):  # 마지막 페이지의 마지막 로그만 없다.
                insert(conn, flood.key(number), flood, number)
            insert(conn, "f" * 64, flood, 7)
            conn.execute("UPDATE waf_event SET grouped_at = ingested_at + interval '1 second' WHERE id <= 10")
            # 다른 WAF의 로그와 폭주가 끝난 뒤의 로그는 세지 않는다.
            conn.execute(
                """INSERT INTO waf_event (source, source_event_id, occurred_at, action, client_ip)
                   SELECT 'CORAZA_AUDIT_JSON', source_event_id, occurred_at, action, client_ip FROM waf_event
                   UNION ALL SELECT 'AWS_WAF', 'after', to_timestamp(%s / 1000.0), 'ALLOW', NULL""",
                [flood.end_ms],
            )
        # 앱이 아직 켜지지 않았거나, 켜지기만 하고 끝까지 읽지 못했다.
        for started in (
            "",
            "INSERT INTO waf_log_read SELECT 'asset', at, at FROM (SELECT now() + interval '1 s' AS at)",
        ):
            with psycopg.connect(url) as conn:
                conn.execute(started)
            unfinished = measure.run(tmp_path / "run", url)
            assert (unfinished["lost"], unfinished["notReadYet"]) == (0, 1)
        with psycopg.connect(url) as conn:
            conn.execute("UPDATE waf_log_read SET read_until = read_until + interval '1 s'")
        with monkeypatch.context() as patch:
            order: list[str] = []
            for name in ("read_run", "last_read", "read_rows"):
                patch.setattr(measure, name, noted(name, getattr(measure, name), order))
            report = measure.run(tmp_path / "run", url)
        assert order == [
            "read_run",
            "last_read",
            "read_rows",
        ]  # 이 순서라야 재는 중에 들어온 로그가 유실이 되지 않는다.
        with monkeypatch.context() as patch, pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            patch.setattr(measure, "read_rows", lambda conn, flood: conn.execute("DELETE FROM waf_event"))
            measure.run(tmp_path / "run", url)
        with psycopg.connect(url) as conn:
            conn.execute("INSERT INTO waf_log_read VALUES ('other', now(), now())")
        with pytest.raises(SystemExit):
            measure.run(tmp_path / "run", url)
    assert (report["storedLogs"], report["inDb"], report["lost"]) == (1_000, 999, 1)
    assert report["lostExamples"] == [{"log": 999, "reason": "givenButNotInDb"}]
    assert (report["duplicateRows"], report["alteredRows"], report["unknownRows"]) == (1, 1, 0)
    assert report["collectDelaySeconds"] | {"p95": 0, "negative": 0} == {
        "logs": 999,
        "p50": 2.5,
        "p95": 0,
        "max": 2.5,
        "negative": 0,
    }
    assert (report["groupDelaySeconds"]["logs"], report["groupDelaySeconds"]["max"]) == (10, 3.5)
    assert abs(report["dbClock"]["aheadSeconds"]) < 60


def noted(name: str, function: Callable[..., Any], order: list[str]) -> Callable[..., Any]:
    def call(*args: Any) -> Any:
        order.append(name)
        return function(*args)

    return call


def insert(conn: psycopg.Connection[Any], key: str, flood: Flood, number: int) -> None:
    """저장된 지 2.5초 뒤에 앱이 넣은 줄."""
    conn.execute(
        """INSERT INTO waf_event (source, source_event_id, occurred_at, action, client_ip, ingested_at)
           VALUES ('AWS_WAF', %s, to_timestamp(%s / 1000.0), 'ALLOW', %s, to_timestamp(%s / 1000.0))""",
        [key, flood.timestamp(number), flood.client_ip(number), flood.stored_at(number) + 2_500],
    )


def test_refuses_calls_that_do_not_belong_to_the_settings(finished: Reader) -> None:
    with pytest.raises(SystemExit):
        measure.measure(replace(SMALL, seed=8), finished.calls, [], finished.clock.now, None)
