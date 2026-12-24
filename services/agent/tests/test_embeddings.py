import json
from collections.abc import Iterator
from typing import Any

import pytest
from fake_server import FakeServer, serving

from defenseloop_agent.embeddings import BATCH, DIMENSIONS, HttpEmbedder


class EmbeddingServer(FakeServer):
    dimensions = DIMENSIONS
    models = ("served-model",) * 3

    def reply(self, body: dict[str, Any]) -> bytes:
        rows = [
            {"object": "embedding", "index": i, "embedding": [float(len(text))] * self.dimensions}
            for i, text in enumerate(body["input"])
        ]
        model = self.models[len(self.requests) - 1]
        return json.dumps({"object": "list", "model": model, "data": rows[::-1]}).encode()


@pytest.fixture
def server() -> Iterator[EmbeddingServer]:
    with serving(EmbeddingServer()) as fake:
        yield fake


def embedder(server: EmbeddingServer) -> HttpEmbedder:
    return HttpEmbedder(server.base_url, "asked-model")


def test_sends_batches_and_keeps_the_order(server: EmbeddingServer) -> None:
    texts = ["가" * n for n in range(1, BATCH + 3)]

    result = embedder(server).embed(texts)

    assert [vector[0] for vector in result.vectors] == [float(len(text)) for text in texts]
    assert [(r["path"], r["model"], len(r["input"])) for r in server.requests] == [
        ("/v1/embeddings", "asked-model", BATCH),
        ("/v1/embeddings", "asked-model", 2),
    ]


def test_reports_the_model_the_server_answered_with(server: EmbeddingServer) -> None:
    assert embedder(server).embed(["글"]).model == "served-model"


def test_rejects_a_model_that_changes_midway(server: EmbeddingServer) -> None:
    server.models = ("one", "two")

    with pytest.raises(ValueError, match="도중에 바뀌었다"):
        embedder(server).embed(["글"] * (BATCH + 1))


def test_rejects_another_dimension(server: EmbeddingServer) -> None:
    server.dimensions = 768

    with pytest.raises(ValueError, match="차원"):
        embedder(server).embed(["글"])
