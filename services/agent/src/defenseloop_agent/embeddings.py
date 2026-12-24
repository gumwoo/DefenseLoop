"""OpenAI 호환 임베딩 서버를 부른다. 로컬은 Ollama, 클러스터는 TEI다."""

import json
import os
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from pydantic import BaseModel

DIMENSIONS = 1024
BATCH = 16


@dataclass(frozen=True)
class Embeddings:
    model: str
    """서버가 답한 모델 이름. 요청에 적은 이름을 쓰지 않는다. TEI는 요청의 이름을 보지 않고 띄운 모델로 답한다."""
    vectors: list[list[float]]


class _Row(BaseModel):
    index: int
    embedding: list[float]


class _Answer(BaseModel):
    model: str
    data: list[_Row]


class Embedder(Protocol):
    def embed(self, texts: Sequence[str]) -> Embeddings: ...


@dataclass(frozen=True)
class HttpEmbedder:
    base_url: str
    """`/v1`까지의 주소. Windows에서 `localhost`로 적으면 IPv6부터 시도하느라 요청마다 2초쯤 늦어진다."""
    model: str
    timeout_seconds: float = 120

    def embed(self, texts: Sequence[str]) -> Embeddings:
        if not texts:
            raise ValueError("임베딩할 글이 없다")
        models: set[str] = set()
        vectors: list[list[float]] = []
        for start in range(0, len(texts), BATCH):
            batch = list(texts[start : start + BATCH])
            answer = self._post({"model": self.model, "input": batch})
            rows = sorted(answer.data, key=lambda row: row.index)
            if [row.index for row in rows] != list(range(len(batch))):
                raise ValueError(f"글 {len(batch)}개를 보냈는데 벡터 {len(rows)}개가 왔다")
            vectors += [row.embedding for row in rows]
            models.add(answer.model)
        if len(models) != 1:
            raise ValueError(f"임베딩 모델이 도중에 바뀌었다: {sorted(models)}")
        if any(len(vector) != DIMENSIONS for vector in vectors):
            raise ValueError(f"벡터의 차원이 {DIMENSIONS}이 아니다")
        return Embeddings(models.pop(), vectors)

    def _post(self, body: dict[str, object]) -> _Answer:
        request = urllib.request.Request(
            f"{self.base_url}/embeddings", json.dumps(body).encode(), {"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
            return _Answer.model_validate_json(response.read())


def configured() -> HttpEmbedder:
    return HttpEmbedder(
        os.environ.get("EMBEDDING_URL", "http://127.0.0.1:11434/v1"), os.environ.get("EMBEDDING_MODEL", "bge-m3")
    )
