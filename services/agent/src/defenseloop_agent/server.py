"""control-plane이 사건 하나를 물으면 답하는 HTTP 서버. 형식은 contracts/의 analysis-*에 있다.

상태를 갖지 않고 사건을 쓰지 않는다. 모델이 답하면 틀린 답이어도 200이고, 다시 묻지 않는다.
"""

import logging
import os
from dataclasses import dataclass, replace
from http.client import HTTPException

import psycopg
import uvicorn
from pydantic import BaseModel, ValidationError
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from defenseloop_agent import embeddings, model
from defenseloop_agent.analysis import UnreadableLog, add_knowledge, messages, prompt_version, response_schema
from defenseloop_agent.embeddings import Embedder
from defenseloop_agent.generated.analysis_failure import AnalysisFailure, Reason
from defenseloop_agent.generated.analysis_request import AnalysisRequest
from defenseloop_agent.generated.analysis_response import AnalysisResponse
from defenseloop_agent.model import Model, NoAnswer
from defenseloop_agent.search import SearchResult, connect

log = logging.getLogger("uvicorn.error")

# control-plane은 180초를 기다린다. 그 전에 끝나야 다음 시도와 겹치지 않는다. DB 연결 5초, SQL 여섯 개까지 더해 173초다.
EMBEDDING_SECONDS = 30
STATEMENT_SECONDS = 3
MODEL_SECONDS = 120

# 같은 사건을 다시 보내도 같은 이유. 나머지는 다시 보내 볼 수 있다.
SAME_AGAIN = {Reason.INVALID_REQUEST, Reason.UNREADABLE_LOG, Reason.INPUT_TOO_LONG, Reason.MODEL_REFUSED}


class Failed(Exception):
    def __init__(self, reason: Reason, cause: str) -> None:
        super().__init__(cause)
        self.reason = reason


@dataclass(frozen=True)
class Knowledge:
    database_url: str
    embedder: Embedder

    def add(self, asked: AnalysisRequest) -> tuple[AnalysisRequest, SearchResult]:
        try:
            with connect(self.database_url) as conn:
                conn.execute(f"SET statement_timeout = '{STATEMENT_SECONDS}s'")
                return add_knowledge(conn, self.embedder, asked)
        except UnreadableLog:
            raise Failed(Reason.UNREADABLE_LOG, "WAF 로그에 필요한 값이 없다") from None
        except (psycopg.Error, OSError, HTTPException, ValueError) as error:
            raise Failed(Reason.SEARCH_FAILED, type(error).__name__) from error


@dataclass(frozen=True)
class Agent:
    model: Model
    knowledge: Knowledge | None
    """없으면 문서를 찾지 않는다."""
    max_input_chars: int

    def answer(self, body: bytes) -> AnalysisResponse:
        try:
            asked = AnalysisRequest.model_validate_json(body)
        except ValidationError:
            raise Failed(Reason.INVALID_REQUEST, "요청이 계약과 다르다") from None
        found = None
        if self.knowledge:
            asked, found = self.knowledge.add(asked)
        said = messages(asked)
        size = sum(len(message["content"]) for message in said)
        if size > self.max_input_chars:
            raise Failed(Reason.INPUT_TOO_LONG, f"{size}자")
        try:
            answer = self.model.answer(said, response_schema(asked))
        except NoAnswer as error:
            raise Failed(_reason(error), str(error)) from error
        return AnalysisResponse(
            output=answer.text,
            knowledgeIds=[chunk.evidence_id for chunk in found.chunks] if found else [],
            knowledgeSnapshot=found.snapshot if found else None,
            model=answer.model,
            promptVersion=prompt_version(),
            finishReason=answer.finish_reason,
            promptTokens=answer.prompt_tokens,
            completionTokens=answer.completion_tokens,
            seconds=round(answer.seconds, 3),
        )


def app(agent: Agent) -> Starlette:
    async def analyze(request: Request) -> Response:
        body = await request.body()
        try:
            return _json(200, await run_in_threadpool(agent.answer, body))
        except Failed as failed:
            log.warning("답을 받지 못했다: %s (%s)", failed.reason, failed)
            status = 422 if failed.reason in SAME_AGAIN else 503
            return _json(status, AnalysisFailure(reason=failed.reason))

    return Starlette(routes=[Route("/analyze", analyze, methods=["POST"])])


def configured() -> Agent:
    knowledge = None
    match os.environ.get("KNOWLEDGE_SEARCH", "on"):
        case "on":
            embedder = replace(embeddings.configured(), timeout_seconds=EMBEDDING_SECONDS)
            knowledge = Knowledge(os.environ["DATABASE_URL"], embedder)
        case "off":
            pass
        case other:
            raise ValueError(f"KNOWLEDGE_SEARCH는 on이나 off다: {other}")
    return Agent(
        replace(model.configured(), timeout_seconds=MODEL_SECONDS), knowledge, int(os.environ["MODEL_MAX_INPUT_CHARS"])
    )


def main() -> None:
    uvicorn.run(
        app(configured()),
        host=os.environ.get("AGENT_HOST", "127.0.0.1"),
        port=int(os.environ.get("AGENT_PORT", "8091")),
    )


def _reason(error: NoAnswer) -> Reason:
    if error.refused:
        return Reason.MODEL_REFUSED
    if error.wrong_settings:
        return Reason.MODEL_REJECTED_SETTINGS
    return Reason.MODEL_TIMEOUT if error.timed_out else Reason.MODEL_UNAVAILABLE


def _json(status: int, body: BaseModel) -> Response:
    return Response(body.model_dump_json(exclude_none=True), status, media_type="application/json")


if __name__ == "__main__":
    main()
