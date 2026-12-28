"""격리된 Docker 네트워크의 컨테이너 안에서만 돈다. 표준 입력의 요청을 Coraza로 보내고 응답 코드를 적는다.

  python -I sender.py <Coraza 이름> <켜져 있어야 할 정책의 SHA-256>

Coraza 뒤의 앱도 이 스크립트가 맡는다. 무엇을 받든 200으로 답한다. 외부로 이어지면 아무것도 보내지 않고 멈춘다.
컨테이너의 Python(3.13)에서 돌므로 3.14에만 있는 문법을 쓰지 않는다.
"""

import json
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import islice
from typing import Any

APP_PORT, CORAZA_PORT = 3000, 8080
OUTSIDE = ("1.1.1.1", "8.8.8.8")
THREADS = 8


class App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self) -> None:
        left = int(self.headers.get("Content-Length") or 0)
        while left > 0 and (read := self.rfile.read(min(left, 65536))):
            left -= len(read)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_"):  # 메서드가 무엇이든 받는다.
            return self.answer
        raise AttributeError(name)

    def log_message(self, format: str, *args: object) -> None:
        pass


def reaches_outside() -> bool:
    for address in OUTSIDE:
        try:
            socket.create_connection((address, 443), 3).close()
            return True
        except OSError:
            continue
    return False


def raw(request: dict[str, Any]) -> bytes:
    """요청 줄과 헤더, 본문. 보낼 글자를 고치지 않으려고 HTTP 라이브러리를 거치지 않는다."""
    body: bytes = request["body"].encode("utf-8", "surrogateescape")
    headers = dict(request["headers"])
    if body or request["method"] not in ("GET", "HEAD", "OPTIONS"):
        headers["Content-Length"] = str(len(body))
    lines = [f"{request['method']} {request['uri']} HTTP/1.1", *(f"{k}: {v}" for k, v in headers.items())]
    return ("\r\n".join([*lines, "Connection: close"]) + "\r\n\r\n").encode("utf-8", "surrogateescape") + body


def send(coraza: str, request: dict[str, Any]) -> str:
    """응답 코드. 답이 없으면 none이다. 다시 보내면 로그가 둘이 되므로 이어지지 않았을 때만 다시 한다."""
    for _ in range(3):
        try:
            connection = socket.create_connection((coraza, CORAZA_PORT), 10)
        except OSError:
            time.sleep(0.5)
            continue
        with connection:
            try:
                connection.settimeout(20)
                connection.sendall(raw(request))
                words = connection.makefile("rb").readline().split()
            except OSError:
                return "none"
            return words[1].decode() if len(words) > 1 else "none"
    return "none"


def main() -> None:
    coraza, policy = sys.argv[1:]
    if reaches_outside():
        sys.exit("외부로 이어진다. 격리된 네트워크가 아니므로 보내지 않는다.")
    server = ThreadingHTTPServer(("0.0.0.0", APP_PORT), App)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    probe = {"method": "GET", "uri": "/", "body": "", "headers": {"Host": "probe"}}
    marked = {**probe, "headers": {"Host": "probe", "X-DefenseLoop-Policy-Sha256": policy}}
    for _ in range(120):  # 이 정책이 켜져 있으면 표지 요청이 418을 받는다.
        if send(coraza, marked) == "418" and send(coraza, probe) == "200":
            break
        time.sleep(1)
    else:
        sys.exit("2분을 기다려도 정책이 켜지지 않거나 앱이 답하지 않는다.")
    with ThreadPoolExecutor(THREADS) as pool:
        requests = (json.loads(line) for line in sys.stdin)
        while batch := list(islice(requests, 500)):  # 3.13의 map은 요청을 모두 읽어 두므로 나눠서 넘긴다.
            for one, status in zip(batch, pool.map(lambda one: send(coraza, one), batch), strict=True):
                print(one["id"], status, flush=True)


if __name__ == "__main__":
    main()
