import json
from collections.abc import Iterator
from typing import Any

import pytest
from fake_server import FakeServer, serving

from defenseloop_agent.model import HttpModel, Message, NoAnswer, configured

ASKED: list[Message] = [{"role": "system", "content": "지시"}, {"role": "user", "content": "자료"}]
SCHEMA = {"type": "object"}


class ChatServer(FakeServer):
    said = "{}"
    broken: bytes | None = None

    def reply(self, body: dict[str, Any]) -> bytes:
        answer = {
            "model": "served-model",
            "choices": [{"index": 0, "message": {"content": self.said}, "finish_reason": "length"}],
            "usage": {"prompt_tokens": 30, "completion_tokens": 4, "total_tokens": 34},
        }
        return json.dumps(answer).encode() if self.broken is None else self.broken


@pytest.fixture
def server() -> Iterator[ChatServer]:
    with serving(ChatServer()) as fake:
        yield fake


def model(server: ChatServer, api_key: str | None = None) -> HttpModel:
    return HttpModel(server.base_url, "asked-model", api_key)


def test_forces_the_schema_through_the_openai_format(server: ChatServer) -> None:
    model(server).answer(ASKED, SCHEMA)

    (request,) = server.requests
    assert (request["path"], request["model"], request["messages"]) == ("/v1/chat/completions", "asked-model", ASKED)
    assert request["response_format"]["type"] == "json_schema"
    assert request["response_format"]["json_schema"]["schema"] == SCHEMA
    assert request["key"] is None


def test_returns_a_broken_answer_as_it_is_and_asks_only_once(server: ChatServer) -> None:
    server.said = '{"incidentId": "잘린 답'

    answer = model(server).answer(ASKED, SCHEMA)

    assert (answer.text, answer.finish_reason, answer.model) == (server.said, "length", "served-model")
    assert (answer.prompt_tokens, answer.completion_tokens) == (30, 4)
    assert len(server.requests) == 1


def test_sends_text_that_is_not_valid_unicode(server: ChatServer) -> None:
    """로그의 값은 요청을 보낸 사람이 쓴다. 짝이 없는 서로게이트로 분석을 멈추게 할 수 없다."""
    asked: list[Message] = [{"role": "user", "content": "\ud800 한글"}]

    model(server).answer(asked, SCHEMA)

    assert server.requests[0]["messages"] == asked


@pytest.mark.parametrize(("status", "refused"), [(400, True), (404, True), (429, False), (502, False)])
def test_no_answer_is_an_error_and_is_not_retried(server: ChatServer, status: int, refused: bool) -> None:
    server.status = status

    with pytest.raises(NoAnswer, match=f"HTTP {status}") as error:
        model(server).answer(ASKED, SCHEMA)
    assert error.value.refused is refused
    assert len(server.requests) == 1


@pytest.mark.parametrize("body", [b"<html>", b'{"error": "x"}', b'{"model": "m", "choices": [], "usage": null}'])
def test_unreadable_response_is_no_answer(server: ChatServer, body: bytes) -> None:
    server.broken = body

    with pytest.raises(NoAnswer):
        model(server).answer(ASKED, SCHEMA)


def test_server_that_is_down_is_no_answer(server: ChatServer) -> None:
    asked = model(server)
    server.shutdown()
    server.server_close()

    with pytest.raises(NoAnswer) as error:
        asked.answer(ASKED, SCHEMA)
    assert not error.value.refused


def test_address_and_model_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODEL_URL", "http://gateway/v1")
    monkeypatch.setenv("MODEL_NAME", "tuned")
    monkeypatch.delenv("MODEL_API_KEY", raising=False)

    assert configured() == HttpModel("http://gateway/v1", "tuned")


def test_sends_the_key_but_does_not_show_it(server: ChatServer) -> None:
    asked = model(server, "test-key")
    asked.answer(ASKED, SCHEMA)

    assert server.requests[0]["key"] == "Bearer test-key"
    assert "test-key" not in repr(asked)
