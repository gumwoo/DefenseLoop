"""CloudWatch Logs를 흉내 낸 서버. 앱이 쓰는 FilterLogEvents 하나에만 답한다. 흉내 낸 것과 정한 것은 README.md에 있다.

저장소 루트에서 실행: just flood-server <기록 폴더>
127.0.0.1에만 연다. 요청의 서명과 자격 증명은 검사하지 않고 남기지도 않는다.
"""

import argparse
import json
import re
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, TextIO

from flood import Flood

LOG_GROUP = "aws-waf-logs-flood"
TARGET = "Logs_20140328.FilterLogEvents"
TOKEN = re.compile(r"(\d{1,20})-(\d{1,20})-(\d{1,20})-(\d{0,20})-(\d{1,20})", re.ASCII)
TOKEN_LIFE_MS = 24 * 3600 * 1000
# 한 페이지의 크기를 AWS가 어떻게 세는지는 문서에 없다. PutLogEvents가 묶음의 크기를 세는 방법을 쓴다.
# 메시지의 UTF-8 바이트에 로그마다 26을 더한다.
EVENT_OVERHEAD = 26
MAX_REQUEST = 64 * 1024
Clock = Callable[[], int]


@dataclass(frozen=True)
class Limits:
    """기본값은 서울 리전의 FilterLogEvents. 근거는 README.md에 있다."""

    calls_per_second: int = 10
    page_bytes: int = 1_048_576
    page_events: int = 10_000
    empty_every: int = 0  # 0이 아니면 다음 페이지가 있는 응답을 이 횟수마다 한 번 비워서 준다.
    answer_ms: int = 0  # 답하기 전에 이만큼 기다린다. 실제 API가 답하는 데 걸리는 시간은 재지 않았다.

    def __post_init__(self) -> None:
        if min(self.calls_per_second, self.page_bytes, self.page_events) < 1:
            raise ValueError("한도는 1 이상이어야 한다.")
        if self.answer_ms < 0:
            raise ValueError("답하는 시간은 0 이상이어야 한다.")
        if self.empty_every < 0 or self.empty_every == 1:
            raise ValueError("빈 페이지는 두 번에 한 번까지다. 매번 비우면 끝까지 읽을 수 없다.")


class ApiError(Exception):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


@dataclass(frozen=True)
class Reply:
    status: int
    body: dict[str, Any]


class LogGroup:
    """로그 그룹 하나. 시각은 `clock`으로만 읽으므로, 테스트는 시계를 빨리 돌릴 수 있다."""

    def __init__(self, flood: Flood, limits: Limits, clock: Clock, record: Callable[[dict[str, Any]], None]) -> None:
        self._flood = flood
        self._limits = limits
        self._clock = clock
        self._record = record
        self._accepted: deque[int] = deque()  # 지난 1초 동안 받아들인 호출의 시각
        self._calls = 0
        self._more = 0  # 다음 페이지가 있는 응답의 수
        self._lock = threading.Lock()

    def answer(self, request: Mapping[str, Any]) -> Reply:
        with self._lock:  # 한 번에 하나씩 답해서 기록의 순서가 답한 순서와 같다.
            began = time.perf_counter()
            self._calls += 1
            now = self._clock()
            start, token = request.get("startTime"), request.get("nextToken")
            call: dict[str, Any] = {
                "call": self._calls,
                "at": now,
                "startTime": start if isinstance(start, int) else None,
                "token": _issued_by(token),
            }
            try:
                self._throttle(now)
                body, page = self._page(request, now)
                reply = Reply(200, body)
                call |= {"status": 200} | page
            except ApiError as error:
                reply = Reply(error.status, {"__type": error.code, "message": str(error)})
                call |= {"status": error.status, "error": error.code}
            self._record(call | {"buildMs": round((time.perf_counter() - began) * 1000, 1)})
            return reply

    def _throttle(self, now: int) -> None:
        while self._accepted and self._accepted[0] <= now - 1000:
            self._accepted.popleft()
        if len(self._accepted) >= self._limits.calls_per_second:
            raise ApiError("ThrottlingException", "Rate exceeded")
        self._accepted.append(now)

    def _page(self, request: Mapping[str, Any], now: int) -> tuple[dict[str, Any], dict[str, Any]]:
        start, end, limit = _checked(request)
        at = self._flood.first_from(start)
        if (token := request.get("nextToken")) is not None:
            at = _resume(token, start, end, now)
        # 저장되지 않은 로그는 보이지 않는다. 로그는 생긴 뒤에 저장되므로 지금보다 뒤에 생긴 로그는 볼 필요가 없다.
        stop = self._flood.first_from((now if end is None else min(now, end)) + 1)
        first = at = self._next_visible(at, stop, now)
        events: list[dict[str, Any]] = []
        size = 0
        empty = False
        if at < stop and self._limits.empty_every and (self._more + 1) % self._limits.empty_every == 0:
            empty = True
        while at < stop and not empty and len(events) < min(limit, self._limits.page_events):
            message = self._flood.message(at)
            added = len(message.encode()) + EVENT_OVERHEAD
            if events and size + added > self._limits.page_bytes:
                break
            size += added
            events.append(
                {
                    "logStreamName": "ap-northeast-2_flood_0",
                    "timestamp": self._flood.timestamp(at),
                    "message": message,
                    "ingestionTime": self._flood.stored_at(at),
                    "eventId": f"{at:056d}",
                }
            )
            at = self._next_visible(at + 1, stop, now)
        body: dict[str, Any] = {"events": events, "searchedLogStreams": []}
        more = at < stop
        if more:
            self._more += 1
            body["nextToken"] = f"{self._calls}-{at}-{start}-{'' if end is None else end}-{now}"
        page = {"from": first, "to": at, "events": len(events), "bytes": size, "more": more}
        return body, page

    def _next_visible(self, number: int, stop: int, now: int) -> int:
        while number < stop and self._flood.stored_at(number) > now:
            number += 1
        return min(number, stop)


def _checked(request: Mapping[str, Any]) -> tuple[int, int | None, int]:
    """흉내 내지 않는 매개변수는 조용히 넘기지 않고 거절한다. 앱의 요청이 바뀌었는데 모르고 시험하는 일을 막는다."""
    if unknown := set(request) - {"logGroupName", "startTime", "endTime", "limit", "nextToken"}:
        raise ApiError("InvalidParameterException", f"not supported by this fake: {', '.join(sorted(unknown))}")
    if request.get("logGroupName") != LOG_GROUP:
        raise ApiError("ResourceNotFoundException", "The specified log group does not exist.")
    start, end, limit = request.get("startTime", 0), request.get("endTime"), request.get("limit", 10_000)
    if not _whole(start) or not (end is None or _whole(end)) or not (_whole(limit) and 1 <= limit <= 10_000):
        raise ApiError("InvalidParameterException", "startTime, endTime or limit is not valid.")
    return start, end, limit


def _whole(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _resume(token: object, start: int, end: int | None, now: int) -> int:
    """토큰은 다음에 줄 로그의 번호다. 다른 기간의 토큰을 AWS가 받는지는 문서에 없어 거절한다."""
    parts = TOKEN.fullmatch(token) if isinstance(token, str) else None
    if parts is None or (int(parts[3]), parts[4]) != (start, "" if end is None else str(end)):
        raise ApiError("InvalidParameterException", "The specified nextToken is invalid.")
    if now - int(parts[5]) > TOKEN_LIFE_MS:
        raise ApiError("InvalidParameterException", "The specified nextToken is expired.")
    return int(parts[2])


def _issued_by(token: object) -> int | str | None:
    """이 토큰을 준 호출의 번호. 이 서버가 준 것이 아니면 받은 값을 남기지 않는다."""
    if token is None:
        return None
    parts = TOKEN.fullmatch(token) if isinstance(token, str) else None
    return int(parts[1]) if parts else "unknown"


class LogServer(ThreadingHTTPServer):
    allow_reuse_address = False  # Windows에서는 켜 두면 두 서버가 같은 포트를 함께 연다.
    daemon_threads = True
    group: LogGroup  # 답하기 전에 넣는다.

    def __init__(self, port: int, answer_ms: int = 0) -> None:
        super().__init__(("127.0.0.1", port), _Handler)
        self.answer_ms = answer_ms

    def handle_error(self, request: Any, client_address: Any) -> None:
        if not isinstance(sys.exception(), ConnectionError):  # 앱이 꺼지면 연결이 끊긴다. 서버의 오류가 아니다.
            super().handle_error(request, client_address)


class _Handler(BaseHTTPRequestHandler):
    server: LogServer
    protocol_version = "HTTP/1.1"  # 앱의 HTTP 클라이언트가 연결을 다시 쓴다.
    disable_nagle_algorithm = True  # 헤더와 본문을 따로 보내므로, 켜 두면 응답마다 상대의 확인을 기다릴 수 있다.

    def do_POST(self) -> None:
        reply = self._reply()
        time.sleep(self.server.answer_ms / 1000)
        body = json.dumps(reply.body, ensure_ascii=False).encode()
        self.send_response(reply.status)
        self.send_header("Content-Type", "application/x-amz-json-1.1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reply(self) -> Reply:
        length = self.headers.get("Content-Length", "")
        if not length.isdecimal() or int(length) > MAX_REQUEST:
            self.close_connection = True  # 본문을 읽지 않았으므로 연결을 다시 쓸 수 없다.
            return Reply(413, {"__type": "RequestEntityTooLargeException", "message": "Content-Length is not valid."})
        body = self.rfile.read(int(length))
        if self.headers.get("X-Amz-Target") != TARGET:
            return Reply(404, {"__type": "UnknownOperationException", "message": f"only {TARGET} is supported"})
        try:
            request = json.loads(body)
        except ValueError:
            request = None
        if not isinstance(request, dict):
            return Reply(400, {"__type": "InvalidParameterException", "message": "The body is not a JSON object."})
        return self.server.group.answer(request)

    def log_message(self, format: str, *args: object) -> None:
        pass


def start_run(folder: Path, flood: Flood, limits: Limits) -> TextIO:
    """설정을 적고 호출 기록을 연다. 정답 목록은 이 설정으로 다시 만든다. 앞 시험의 기록이 있는 폴더는 받지 않는다."""
    folder.mkdir(parents=True, exist_ok=True)
    settings = {"flood": asdict(flood), "limits": asdict(limits)}
    with (folder / "run.json").open("x", encoding="utf-8", newline="\n") as file:
        file.write(json.dumps(settings, indent=2) + "\n")
    return (folder / "calls.jsonl").open("x", encoding="utf-8", newline="\n")


def read_run(folder: Path) -> tuple[Flood, list[dict[str, Any]]]:
    settings = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    lines = (folder / "calls.jsonl").read_text(encoding="utf-8").split("\n")
    # 서버가 쓰는 중에 읽으면 마지막 줄이 덜 써졌을 수 있다. 줄바꿈으로 끝난 줄만 읽는다.
    return Flood(**settings["flood"]), [json.loads(line) for line in lines[:-1]]


def writer(file: TextIO) -> Callable[[dict[str, Any]], None]:
    def record(call: dict[str, Any]) -> None:
        file.write(json.dumps(call) + "\n")
        file.flush()

    return record


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def main() -> None:
    flood, limits = Flood(seed=1, start_ms=1), Limits()
    parser = argparse.ArgumentParser(description="CloudWatch Logs를 흉내 낸 서버(127.0.0.1에만 연다)")
    parser.add_argument("folder", type=Path, help="설정과 호출 기록을 남길 새 폴더")
    parser.add_argument("--port", type=int, default=18_100)
    parser.add_argument("--start-in", type=int, default=60, help="몇 초 뒤부터 로그가 생기는지")
    parser.add_argument("--seed", type=int, default=flood.seed)
    parser.add_argument("--per-second", type=int, default=flood.per_second)
    parser.add_argument("--seconds", type=int, default=flood.seconds)
    parser.add_argument("--record-bytes", type=int, default=flood.record_bytes)
    parser.add_argument("--min-delay-ms", type=int, default=flood.min_delay_ms)
    parser.add_argument("--max-delay-ms", type=int, default=flood.max_delay_ms)
    parser.add_argument("--late-share", type=float, default=flood.late_share, help="더 늦게 저장되는 로그의 비율")
    parser.add_argument("--late-ms", type=int, default=flood.late_ms, help="그런 로그가 늦는 최대")
    parser.add_argument("--calls-per-second", type=int, default=limits.calls_per_second)
    parser.add_argument("--page-bytes", type=int, default=limits.page_bytes)
    parser.add_argument("--page-events", type=int, default=limits.page_events)
    parser.add_argument("--empty-every", type=int, default=limits.empty_every, help="몇 번에 한 번 빈 페이지를 줄지")
    parser.add_argument("--answer-ms", type=int, default=limits.answer_ms, help="답하기 전에 기다리는 시간")
    args = vars(parser.parse_args())
    folder, port, start_in = args.pop("folder"), args.pop("port"), args.pop("start_in")
    limits = Limits(**{name: args.pop(name) for name in asdict(limits)})
    flood = Flood(start_ms=now_ms() + start_in * 1000, **args)

    # 포트를 먼저 연다. 열지 못하면 기록 폴더를 만들지 않는다.
    with LogServer(port, limits.answer_ms) as server, start_run(folder, flood, limits) as calls:
        server.group = LogGroup(flood, limits, now_ms, writer(calls))
        starts, ends = (datetime.fromtimestamp(ms / 1000).strftime("%H:%M:%S") for ms in (flood.start_ms, flood.end_ms))
        print(f"http://127.0.0.1:{port}/ 로그 그룹 {LOG_GROUP}")
        print(f"로그 {flood.count:,}건이 {starts}부터 {ends}까지 생긴다. 멈추려면 Ctrl+C.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("멈췄다.")


if __name__ == "__main__":
    main()
