"""서비스인 척 포트를 열어 두고, 요청을 받으면 다른 서비스에 TCP로 연결해 본다(docs/design/network-incident.md).

판정은 하지 않는다. 연결할 때마다 어떻게 끝났는지만 돌려준다. 연결할 수 있는 곳은 띄울 때 준 목록뿐이다.
표준 라이브러리만 쓴다. 공식 Python 이미지에 이 파일만 얹어 띄운다.
"""

import argparse
import json
import signal
import socket
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import override
from urllib.parse import parse_qs, urlsplit

ATTEMPTS = 3
TIMEOUT_SECONDS = 3.0


def connect(host: str, port: int) -> str:
    """한 번 연결해 본다. 돌려주는 값은 control-plane의 ProbeClient.Attempt와 같아야 한다."""
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT_SECONDS):
            return "CONNECTED"
    except TimeoutError:
        return "TIMEOUT"
    except ConnectionRefusedError:
        return "REFUSED"
    except socket.gaierror:
        return "UNRESOLVED"
    except OSError:
        return "ERROR"


def attempts(host: str, port: int) -> list[str]:
    """연결될 때까지, 많아야 세 번 시도한다."""
    results: list[str] = []
    while len(results) < ATTEMPTS and "CONNECTED" not in results:
        results.append(connect(host, port))
    return results


def address(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    if not host:
        raise argparse.ArgumentTypeError(f"host:port여야 한다: {text}")
    return host, int(port)


class ControlServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, targets: list[tuple[str, int]]) -> None:
        super().__init__(("", port), ControlHandler)
        self.targets = {f"{host}:{number}": (host, number) for host, number in targets}


class ControlHandler(BaseHTTPRequestHandler):
    server: ControlServer

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        target = self.server.targets.get(parse_qs(url.query).get("to", [""])[0])
        if url.path == "/health":
            self.reply(200, {})
        elif url.path == "/connect" and target:
            self.reply(200, {"attempts": attempts(*target)})
        else:
            self.reply(404, {})

    def reply(self, status: int, body: dict[str, list[str]]) -> None:
        content = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    @override
    def log_message(self, format: str, *args: object) -> None:
        """시험과 readiness 확인으로 쉬지 않고 오는 요청을 남기지 않는다."""


class ServicePort(socketserver.ThreadingTCPServer):
    """연결을 받고 바로 닫는다."""

    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--control", type=int, default=9090, help="시험 요청을 받는 포트")
    parser.add_argument("--listen", type=int, help="서비스인 척 열어 둘 포트")
    parser.add_argument("--target", type=address, action="append", default=[], help="연결해 볼 수 있는 곳(host:port)")
    options = parser.parse_args()
    # 컨테이너의 첫 프로세스는 처리기를 따로 두지 않으면 SIGTERM을 무시한다. 그러면 Pod를 지울 때마다 30초를 기다린다.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    if options.listen:
        service = ServicePort(("", options.listen), socketserver.BaseRequestHandler)
        threading.Thread(target=service.serve_forever, daemon=True).start()
    ControlServer(options.control, options.target).serve_forever()


if __name__ == "__main__":
    main()
