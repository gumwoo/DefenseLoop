"""OpenAI 호환 채팅 서버를 부른다. 로컬은 Ollama, 클러스터는 Model Gateway 뒤의 vLLM이다."""

import json
import os
import time
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from http.client import HTTPException
from typing import Any, Literal, Protocol, TypedDict
from urllib.error import HTTPError

from pydantic import BaseModel, ValidationError


class Message(TypedDict):
    role: Literal["system", "user"]
    content: str


@dataclass(frozen=True)
class ModelAnswer:
    text: str
    """모델이 쓴 글자 그대로. 계약에 맞지 않을 수 있다."""
    model: str
    finish_reason: str | None
    """`length`면 답이 max_tokens에서 잘렸다."""
    prompt_tokens: int
    completion_tokens: int
    seconds: float


class _Said(BaseModel):
    content: str | None = None


class _Choice(BaseModel):
    message: _Said
    finish_reason: str | None = None


class _Usage(BaseModel):
    prompt_tokens: int
    completion_tokens: int


class _Answer(BaseModel):
    model: str
    choices: list[_Choice]
    usage: _Usage


class NoAnswer(Exception):
    """모델의 답을 받지 못했다. 형식이 틀린 답과 다르다. 그것은 답이므로 그대로 돌려준다."""

    def __init__(self, reason: str, status: int | None = None, timed_out: bool = False) -> None:
        super().__init__(reason)
        self.status = status
        self.timed_out = timed_out or status in (408, 504)

    @property
    def wrong_settings(self) -> bool:
        """키나 주소, 모델 이름이 틀렸다. 어느 사건을 보내도 같다."""
        return self.status in (401, 403, 404)

    @property
    def refused(self) -> bool:
        """이 입력을 다시 보내도 같다. 입력이 문맥 길이를 넘거나, 서버가 스키마를 받지 않을 때다."""
        refused = self.status is not None and 400 <= self.status < 500 and self.status not in (408, 429)
        return refused and not self.wrong_settings


class Model(Protocol):
    def answer(self, messages: Sequence[Message], schema: dict[str, Any]) -> ModelAnswer: ...


@dataclass(frozen=True)
class HttpModel:
    base_url: str
    """`/v1`까지의 주소. Windows에서는 `localhost` 대신 `127.0.0.1`로 적는다(TS-006)."""
    model: str
    api_key: str | None = field(default=None, repr=False)
    timeout_seconds: float = 300
    max_tokens: int = 1024
    seed: int = 7

    def answer(self, messages: Sequence[Message], schema: dict[str, Any]) -> ModelAnswer:
        """한 번만 부른다. 답을 받지 못하면 NoAnswer가 난다. 형식이 틀린 답은 그대로 돌려준다."""
        body = {
            "model": self.model,
            "messages": list(messages),
            "temperature": 0,
            "seed": self.seed,
            "max_tokens": self.max_tokens,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "AnalysisResult", "strict": True, "schema": schema},
            },
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(f"{self.base_url}/chat/completions", json.dumps(body).encode(), headers)
        started = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                answer = _Answer.model_validate_json(response.read())
        except HTTPError as error:
            raise NoAnswer(f"HTTP {error.code}", error.code) from error
        except (OSError, HTTPException) as error:  # 연결 실패, 시간 초과, 도중에 끊김
            timed_out = isinstance(getattr(error, "reason", error), TimeoutError)
            raise NoAnswer(type(error).__name__, timed_out=timed_out) from error
        except ValidationError as error:
            raise NoAnswer("서버의 응답이 채팅 API의 모양이 아니다") from error
        if not answer.choices:
            raise NoAnswer("서버의 응답에 답이 없다")
        choice = answer.choices[0]
        return ModelAnswer(
            choice.message.content or "",
            answer.model,
            choice.finish_reason,
            answer.usage.prompt_tokens,
            answer.usage.completion_tokens,
            time.perf_counter() - started,
        )


def configured() -> HttpModel:
    """환경 변수로 정한 모델. 문맥 길이가 모델에 적혀 있어, 이름을 빠뜨리면 다른 모델로 넘어가지 않고 멈춘다."""
    return HttpModel(
        os.environ.get("MODEL_URL", "http://127.0.0.1:11434/v1"),
        os.environ["MODEL_NAME"],
        os.environ.get("MODEL_API_KEY"),
    )
