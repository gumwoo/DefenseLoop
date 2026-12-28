"""모델 없이 vLLM의 모양만 흉내 내는 서버. 시험과 연습(just release-rehearsal)에 쓴다. 표준 라이브러리만 쓴다.

  python fake_vllm.py <기본 모델> [<어댑터>...]   # 배포처럼 127.0.0.1:8000에만 연다

vLLM처럼 올라와 있지 않은 이름에는 404를 주고, 답한 모델의 이름을 응답에 적는다. 답은 스키마에 맞는 아무 값이다.
"""

import hashlib
import json
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class FakeVllm(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, models: list[str], port: int = 0) -> None:
        super().__init__(("127.0.0.1", port), Handler)
        self.models = models

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}/v1"

    def said(self, body: dict[str, Any]) -> str:
        schema = body.get("response_format", {}).get("json_schema", {}).get("schema", {"type": "string"})
        chosen = int(hashlib.sha256(json.dumps([body["model"], body["messages"]]).encode()).hexdigest(), 16)
        return json.dumps(filled(schema, schema.get("$defs", {}), chosen), ensure_ascii=False)


@contextmanager
def running[Fake: FakeVllm](fake: Fake) -> Iterator[Fake]:
    with fake:
        threading.Thread(target=fake.serve_forever, args=[0.05], daemon=True).start()
        yield fake
        fake.shutdown()


def filled(schema: dict[str, Any], defs: dict[str, Any], chosen: int) -> Any:
    if "$ref" in schema:
        return filled(defs[schema["$ref"].rsplit("/", 1)[1]], defs, chosen)
    if "enum" in schema:
        return schema["enum"][chosen % len(schema["enum"])]
    if schema["type"] == "object":
        return {name: filled(value, defs, chosen) for name, value in schema["properties"].items()}
    if schema["type"] == "array":
        return [filled(schema["items"], defs, chosen) for _ in range(schema.get("minItems", 0))]
    return "fake"


class Handler(BaseHTTPRequestHandler):
    server: FakeVllm
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        if self.path == "/v1/models":
            base = self.server.models[0]
            # 어댑터의 max_model_len은 vLLM도 비워 둔다.
            rows = [{"id": m, "root": m, "parent": base, "max_model_len": None} for m in self.server.models[1:]]
            self.reply(200, {"data": [{"id": base, "root": base, "parent": None, "max_model_len": 8192}, *rows]})
        else:
            self.reply(200 if self.path in ("/health", "/metrics") else 404, {})

    def do_POST(self) -> None:
        try:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"] or 0)))
            known = body["model"] in self.server.models
        except (ValueError, LookupError, TypeError) as error:  # 괄호는 연습 이미지의 Python(3.13)에 필요하다
            return self.reply(400, {"error": str(error)})
        if self.path != "/v1/chat/completions" or not known:
            return self.reply(404, {})
        choice = {"index": 0, "message": {"content": self.server.said(body)}, "finish_reason": "stop"}
        usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
        self.reply(200, {"model": body["model"], "choices": [choice], "usage": usage})

    def reply(self, status: int, body: dict[str, Any]) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: object) -> None:
        pass


if __name__ == "__main__":
    FakeVllm(sys.argv[1:], 8000).serve_forever()
