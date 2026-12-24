import json
import threading
import time
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.error import HTTPError

import pytest
import uvicorn
from fake_server import serving
from test_analysis import ASKED, ORDERED, waf_log
from test_model import ChatServer, model
from test_search import CHUNKS, SQLI, WordEmbedder

from defenseloop_agent.analysis import prompt_version
from defenseloop_agent.embeddings import HttpEmbedder
from defenseloop_agent.generated.analysis_failure import AnalysisFailure
from defenseloop_agent.generated.analysis_response import AnalysisResponse
from defenseloop_agent.search import Connection, index
from defenseloop_agent.server import Agent, Knowledge, app, configured

EXAMPLES = Path(__file__).resolve().parents[3] / "contracts" / "examples"
CLOSED = "127.0.0.1:1"


@pytest.fixture
def chat() -> Iterator[ChatServer]:
    with serving(ChatServer()) as fake:
        yield fake


def agent(chat: ChatServer, knowledge: Knowledge | None = None) -> Agent:
    return Agent(model(chat), knowledge, max_input_chars=50_000)


@contextmanager
def running(agent: Agent) -> Iterator[str]:
    server = uvicorn.Server(uvicorn.Config(app(agent), host="127.0.0.1", port=0, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert time.monotonic() < deadline, "서버가 뜨지 않았다"
        time.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}/analyze"
    server.should_exit = True
    thread.join(10)


def ask(agent: Agent, body: str | None = None) -> tuple[int, dict[str, Any]]:
    data = (ASKED.model_dump_json() if body is None else body).encode()
    with running(agent) as url:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data), timeout=20) as response:
                return response.status, json.loads(response.read())
        except HTTPError as error:
            return error.code, json.loads(error.read())


def test_broken_answer_is_returned_as_it_is(chat: ChatServer) -> None:
    chat.said = '{"incidentId": "잘린 답'

    status, said = ask(agent(chat))

    assert status == 200
    assert said.pop("seconds") >= 0
    assert said == {
        "output": chat.said,
        "knowledgeIds": [],
        "model": "served-model",
        "promptVersion": prompt_version(),
        "finishReason": "length",
        "promptTokens": 30,
        "completionTokens": 4,
    }
    assert len(chat.requests) == 1


def test_names_the_documents_it_gave_to_the_model(chat: ChatServer, conn: Connection, database_url: str) -> None:
    indexed = index(conn, WordEmbedder(), CHUNKS)

    status, said = ask(agent(chat, Knowledge(database_url, WordEmbedder())))

    given = json.loads(chat.requests[0]["messages"][1]["content"])["evidence"]
    assert status == 200
    assert said["knowledgeIds"] == [e["id"] for e in given if e["source"] == "KNOWLEDGE"]
    assert SQLI.evidence_id in said["knowledgeIds"]
    assert said["knowledgeSnapshot"] == indexed.snapshot


@pytest.mark.parametrize("body", ["", "[]", '{"incidentId": "i"}', ASKED.model_dump_json()[:-1] + ',"more":1}'])
def test_request_outside_the_contract_is_not_asked(chat: ChatServer, body: str) -> None:
    assert ask(agent(chat), body) == (422, {"reason": "INVALID_REQUEST"})
    assert chat.requests == []


@pytest.mark.parametrize("log", [waf_log(path=None), waf_log().model_copy(update={"source": "KEV"})])
def test_log_that_cannot_be_read_is_not_asked(chat: ChatServer, database_url: str, log: Any) -> None:
    body = ASKED.model_copy(update={"evidence": [log]}).model_dump_json()

    assert ask(agent(chat, Knowledge(database_url, WordEmbedder())), body) == (422, {"reason": "UNREADABLE_LOG"})
    assert chat.requests == []


def test_long_input_is_not_cut(chat: ChatServer) -> None:
    body = ASKED.model_copy(update={"evidence": [waf_log(query="a" * 50_000)]}).model_dump_json()

    assert ask(agent(chat), body) == (422, {"reason": "INPUT_TOO_LONG"})
    assert chat.requests == []


@pytest.mark.parametrize(
    ("model_status", "status", "reason"),
    [
        (400, 422, "MODEL_REFUSED"),
        (401, 503, "MODEL_REJECTED_SETTINGS"),
        (404, 503, "MODEL_REJECTED_SETTINGS"),
        (429, 503, "MODEL_UNAVAILABLE"),
        (502, 503, "MODEL_UNAVAILABLE"),
        (504, 503, "MODEL_TIMEOUT"),
    ],
)
def test_only_a_refused_input_is_final(chat: ChatServer, model_status: int, status: int, reason: str) -> None:
    chat.status = model_status
    chat.broken = ORDERED.encode()

    assert ask(agent(chat)) == (status, {"reason": reason})
    assert len(chat.requests) == 1


def test_slow_model_is_a_timeout(chat: ChatServer) -> None:
    chat.delay_seconds = 0.5
    slow = replace(model(chat), timeout_seconds=0.05)

    assert ask(replace(agent(chat), model=slow)) == (503, {"reason": "MODEL_TIMEOUT"})


def test_search_that_fails_is_not_skipped(chat: ChatServer, conn: Connection, database_url: str) -> None:
    index(conn, WordEmbedder(), CHUNKS)
    no_database = Knowledge(f"postgresql://u:p@{CLOSED}/d", WordEmbedder())
    no_embedder = Knowledge(database_url, HttpEmbedder(f"http://{CLOSED}/v1", "bge-m3"))

    for knowledge in (no_database, no_embedder):
        assert ask(agent(chat, knowledge)) == (503, {"reason": "SEARCH_FAILED"})
    assert chat.requests == []


def test_examples_shared_with_the_control_plane(chat: ChatServer) -> None:
    status, _ = ask(agent(chat), (EXAMPLES / "analysis-request.valid.json").read_text(encoding="utf-8"))

    assert status == 200
    AnalysisResponse.model_validate_json((EXAMPLES / "analysis-response.valid.json").read_bytes())
    AnalysisFailure.model_validate_json((EXAMPLES / "analysis-failure.valid.json").read_bytes())


def test_search_is_only_off_when_told_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODEL_NAME", "m")
    monkeypatch.setenv("MODEL_MAX_INPUT_CHARS", "100")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("KNOWLEDGE_SEARCH", raising=False)
    with pytest.raises(KeyError, match="DATABASE_URL"):
        configured()

    monkeypatch.setenv("KNOWLEDGE_SEARCH", "false")
    with pytest.raises(ValueError, match="on이나 off"):
        configured()

    monkeypatch.setenv("KNOWLEDGE_SEARCH", "off")
    assert configured().knowledge is None
