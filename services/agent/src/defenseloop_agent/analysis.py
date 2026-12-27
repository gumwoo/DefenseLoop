"""사건 하나를 모델에게 물어 답을 글자 그대로 돌려준다. 설계는 docs/design/analysis-agent.md에 있다.

답이 계약에 맞는지는 여기서 고치지도, 다시 묻지도 않는다. 판정은 control-plane의 검증기가 한다.
"""

import hashlib
import json
from collections.abc import Sequence
from importlib.resources import files
from typing import Any

from pydantic import BaseModel, ValidationError

from defenseloop_agent.embeddings import Embedder
from defenseloop_agent.generated.analysis_request import AnalysisRequest, EvidenceItem
from defenseloop_agent.generated.analysis_result import AnalysisResult, IncidentType
from defenseloop_agent.model import Message, Model, ModelAnswer
from defenseloop_agent.search import SOURCE, Connection, Request, SearchResult, incident_query, search

WAF_LOG = "WAF_LOG"
INSTRUCTIONS = files("defenseloop_agent").joinpath("instructions.md").read_text(encoding="utf-8")
# 웹 공격 사건(S1)에서 쓰는 판단 항목(eval/label-guide.md 5절)
FIELDS = ("matchedRule", "wafDecision", "assetExposed", "appImpact", "mitigationVerified", "blockScope", "coreFlow")
# 모델이 고를 수 있는 유형. 계약에 유형이 늘어도 여기 적지 않으면 모델이 받는 스키마는 그대로다.
INCIDENT_TYPES = (
    IncidentType.WEB_ATTACK_BLOCKED,
    IncidentType.WAF_MISS,
    IncidentType.WAF_FALSE_POSITIVE,
    IncidentType.UNDETERMINED,
)


class UnreadableLog(ValueError):
    """문서를 찾는 데 쓸 값이 WAF 로그에 없다."""


class _WafLog(BaseModel):
    method: str
    path: str
    action: str
    stoppedBy: str | None
    matchedRules: tuple[str, ...]


def add_knowledge(conn: Connection, embedder: Embedder, asked: AnalysisRequest) -> tuple[AnalysisRequest, SearchResult]:
    """사건에 맞는 문서를 찾아 근거에 더한다."""
    try:
        logs = [_WafLog.model_validate_json(e.content) for e in asked.evidence if e.source == WAF_LOG]
    except ValidationError:
        raise UnreadableLog from None  # 원래 예외에는 요청을 보낸 사람이 쓴 글이 들어 있다.
    if not logs:
        raise UnreadableLog
    requests = [
        Request(
            log.method,
            log.path,
            tuple(dict.fromkeys(([log.stoppedBy] if log.stoppedBy else []) + list(log.matchedRules))),
            log.action != "ALLOW",
        )
        for log in logs
    ]
    found = search(conn, embedder, incident_query(conn, requests))
    documents = [EvidenceItem(id=c.evidence_id, source=SOURCE, content=c.content) for c in found.chunks]
    return with_documents(asked, documents), found


def with_documents(asked: AnalysisRequest, documents: Sequence[EvidenceItem]) -> AnalysisRequest:
    """문서를 로그 앞에 둔다. 뒤에 두면 로컬 모델이 통과한 공격을 놓쳤다(experiments/probe-agent-documents)."""
    return asked.model_copy(update={"evidence": [*documents, *asked.evidence]})


def analyze(model: Model, asked: AnalysisRequest) -> ModelAnswer:
    return model.answer(messages(asked), response_schema(asked))


def messages(asked: AnalysisRequest) -> list[Message]:
    """지시문과 자료를 나눈다. 요청을 보낸 사람이 쓴 글은 사용자 메시지의 JSON 문자열 안에만 있다."""
    body = asked.model_dump()
    body["evidence"] = [item | {"content": _readable(item["content"])} for item in body["evidence"]]
    # 모델 서버는 글 속의 <|im_end|>를 메시지를 끝내는 특수 토큰으로 읽는다. JSON으로는 같은 글자인 표기로 바꾼다.
    said = json.dumps(body, ensure_ascii=False).replace("<|", "\\u003c|")
    return [{"role": "system", "content": INSTRUCTIONS}, {"role": "user", "content": said}]


def response_schema(asked: AnalysisRequest) -> dict[str, Any]:
    """계약 스키마에서 고를 수 있는 값을 이 사건에 준 것으로 좁힌다. 계약에 맞지 않는 답이 새로 맞게 되지는 않는다."""
    if not asked.evidence:
        raise ValueError("근거가 없는 사건은 묻지 않는다")
    schema = AnalysisResult.model_json_schema()
    properties = schema["properties"]
    # 같은 로그에 ID만 달라져도 바뀌던 값이라 묻지 않는다. control-plane이 WAF 로그로 정한다(ADR-015).
    del properties["uncertainty"], schema["$defs"]["Uncertainty"]
    schema["$defs"]["IncidentType"]["enum"] = [kind.value for kind in INCIDENT_TYPES]
    properties["incidentId"] = _one_of([asked.incidentId])
    properties["templateId"] = _one_of(asked.templates)
    properties["impactScope"] |= {"items": _one_of(asked.assets), "maxItems": len(asked.assets)}
    properties["findings"] |= {"maxItems": len(FIELDS)}
    finding = schema["$defs"]["Finding"]["properties"]
    finding["field"] = _one_of(FIELDS)
    finding["evidenceIds"] |= {"items": _one_of([e.id for e in asked.evidence]), "maxItems": len(asked.evidence)}
    # Ollama는 스키마의 순서를 버리고 이름순으로 쓰게 한다. 스키마의 순서를 따르는 서버에서도 같은 순서로 쓰게 맞춘다.
    schema["properties"] = dict(sorted(properties.items()))
    schema["$defs"]["Finding"]["properties"] = dict(sorted(finding.items()))
    return schema


def prompt_version() -> str:
    """지시문, 근거의 순서, 답의 모양이 같으면 같은 값이다. 점수를 견줄 때 같은 프롬프트로 냈는지 본다."""
    sample = AnalysisRequest(
        incidentId="i", assets=["a"], templates=["t"], evidence=[EvidenceItem(id="e", source=WAF_LOG, content="{}")]
    )
    sample = with_documents(sample, [EvidenceItem(id="k", source=SOURCE, content="k")])
    text = json.dumps([messages(sample), response_schema(sample)], ensure_ascii=False)
    return f"prompt-{hashlib.sha256(text.encode()).hexdigest()[:12]}"


def _one_of(values: Sequence[str]) -> dict[str, Any]:
    return {"type": "string", "enum": list(values)} if values else {"type": "string"}


def _readable(content: str) -> Any:
    """WAF 로그는 JSON이라 풀어서 넣는다. 글 안에 또 글로 넣으면 따옴표마다 역슬래시가 붙는다."""
    try:
        value = json.loads(content)
    except ValueError:
        return content
    return value if isinstance(value, dict) else content
