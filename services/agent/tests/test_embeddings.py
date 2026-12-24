import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from defenseloop_agent.embeddings import BATCH, DIMENSIONS, HttpEmbedder


class FakeServer(HTTPServer):
    requests: list[dict[str, Any]]
    dimensions: int
    models: list[str]


class Handler(BaseHTTPRequestHandler):
    server: FakeServer

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append({"path": self.path, **body})
        rows = [
            {"object": "embedding", "index": i, "embedding": [float(len(text))] * self.server.dimensions}
            for i, text in enumerate(body["input"])
        ]
        answer = json.dumps({"object": "list", "model": self.server.models.pop(0), "data": rows[::-1]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def server() -> Iterator[FakeServer]:
    with FakeServer(("127.0.0.1", 0), Handler) as fake:
        fake.requests, fake.dimensions, fake.models = [], DIMENSIONS, ["served-model"] * 3
        threading.Thread(target=fake.serve_forever, daemon=True).start()
        yield fake
        fake.shutdown()


def embedder(server: FakeServer) -> HttpEmbedder:
    return HttpEmbedder(f"http://127.0.0.1:{server.server_port}/v1", "asked-model")


def test_sends_batches_and_keeps_the_order(server: FakeServer) -> None:
    texts = ["가" * n for n in range(1, BATCH + 3)]

    result = embedder(server).embed(texts)

    assert [vector[0] for vector in result.vectors] == [float(len(text)) for text in texts]
    assert [(r["path"], r["model"], len(r["input"])) for r in server.requests] == [
        ("/v1/embeddings", "asked-model", BATCH),
        ("/v1/embeddings", "asked-model", 2),
    ]


def test_reports_the_model_the_server_answered_with(server: FakeServer) -> None:
    assert embedder(server).embed(["글"]).model == "served-model"


def test_rejects_a_model_that_changes_midway(server: FakeServer) -> None:
    server.models = ["one", "two"]

    with pytest.raises(ValueError, match="도중에 바뀌었다"):
        embedder(server).embed(["글"] * (BATCH + 1))


def test_rejects_another_dimension(server: FakeServer) -> None:
    server.dimensions = 768

    with pytest.raises(ValueError, match="차원"):
        embedder(server).embed(["글"])
