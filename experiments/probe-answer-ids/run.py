"""같은 사건에서 ID나 시각만 바꿔 물어 모델의 답이 바뀌는지 본다. 방법과 판정은 README.md에 있다.

저장소 루트에서 실행:
  export MODEL_URL=http://127.0.0.1:11435/v1 MODEL_NAME=defenseloop-qwen3-4b
  uv run --project services/agent python experiments/probe-answer-ids/run.py ask <새 결과 파일>
  uv run --project services/agent python experiments/probe-answer-ids/run.py count <결과 파일>
"""

import hashlib
import json
import random
import sys
import uuid
from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from defenseloop_agent.analysis import analyze, prompt_version, with_documents
from defenseloop_agent.generated.analysis_request import AnalysisRequest, EvidenceItem
from defenseloop_agent.knowledge import load
from defenseloop_agent.model import configured
from defenseloop_agent.search import SOURCE

ROOT = Path(__file__).resolve().parents[2]
TIMES = 4
WANTED = {"waf-rule-block-v1": 6, "NO_ACTION": 2}
Row = dict[str, Any]


def rows(path: Path) -> Iterator[Row]:
    with path.open(encoding="utf-8") as lines:
        yield from map(json.loads, lines)


def cases() -> list[AnalysisRequest]:
    """학습 분할의 공격 사건만 고른다. 정답은 사건을 고를 때만 본다."""
    inputs = {
        row["incidentId"]: AnalysisRequest.model_validate(row)
        for row in rows(ROOT / "experiments/run-agent-v1-local/inputs/train.jsonl")
    }
    labels = [row for row in rows(ROOT / "eval/golden-v1/main/incidents.jsonl") if row["split"] == "train"]
    labels.sort(key=lambda row: hashlib.sha256(row["incidentId"].encode()).hexdigest())
    left, seen, chosen = dict(WANTED), set(), []
    for row in labels:
        template, rules = row["templateIds"][0], row["findings"]["matchedRule"]
        attack = row["incidentType"] in ("WAF_MISS", "WEB_ATTACK_BLOCKED")
        if attack and left.get(template) and (template, rules) not in seen:
            left[template] -= 1
            seen.add((template, rules))
            chosen.append(inputs[row["incidentId"]])
    return chosen


def renamed(asked: AnalysisRequest, incident: str, logs: list[str], documents: bool, time: str | None) -> Row:
    """ID와 시각만 바꾼 입력. 문서를 로그 앞에 둔다."""
    found = [e for e in asked.evidence if e.source == SOURCE]
    given = [e for e in asked.evidence if e.source != SOURCE]
    if documents:
        found = [e.model_copy(update={"id": f"doc-{n}"}) for n, e in enumerate(found, 1)]
    changed = []
    for id_, item in zip(logs, given, strict=True):
        log = json.loads(item.content)
        if time:
            log["occurredAt"] = time
        changed.append(EvidenceItem(id=id_, source=item.source, content=json.dumps(log, ensure_ascii=False)))
    base = asked.model_copy(update={"incidentId": incident, "evidence": changed})
    return with_documents(base, found).model_dump()


def plan() -> list[Row]:
    pick = random.Random(20261227)
    asks: list[Row] = []
    for number, asked in enumerate(cases()):
        count = sum(e.source != SOURCE for e in asked.evidence)
        for turn in range(TIMES):
            first = pick.randrange(3000, 9900)
            incident = str(uuid.UUID(int=pick.getrandbits(128), version=4))
            logs = [f"ev-waf-{first + n}" for n in range(count)]
            asks.append(
                {"arm": "real-ids", "case": number, "turn": turn, "asked": renamed(asked, incident, logs, False, None)}
            )
    for number, asked in enumerate(cases()):
        logs = [f"log-{n}" for n in range(1, sum(e.source != SOURCE for e in asked.evidence) + 1)]
        for turn in range(TIMES):
            time = (
                f"2026-{pick.randrange(1, 13):02}-{pick.randrange(1, 29):02}T{pick.randrange(24):02}"
                f":{pick.randrange(60):02}:{pick.randrange(60):02}.{pick.randrange(10**6):06}Z"
            )
            asks.append(
                {"arm": "alias", "case": number, "turn": turn, "asked": renamed(asked, "incident-1", logs, True, time)}
            )
    return asks + [ask | {"arm": "repeat"} for ask in asks if ask["arm"] == "real-ids" and ask["turn"] == 0]


def ask(path: Path) -> None:
    model = configured()
    known = {chunk.evidence_id for chunk in load(ROOT / "services/agent/knowledge")}
    if any(e.source == SOURCE and e.id not in known for asked in cases() for e in asked.evidence):
        raise SystemExit("저장된 입력에 지금 문서에 없는 조각이 있다.")
    with path.open("x", encoding="utf-8", newline="\n") as out:
        for row in plan():
            answer = analyze(model, AnalysisRequest.model_validate(row["asked"]))
            logs = [e["id"] for e in row["asked"]["evidence"] if e["source"] != SOURCE]
            written = {key: row[key] for key in ("arm", "case", "turn")} | {
                "incidentId": row["asked"]["incidentId"],
                "logIds": logs,
                "promptVersion": prompt_version(),
                "output": answer.text,
                "finishReason": answer.finish_reason,
                "promptTokens": answer.prompt_tokens,
                "completionTokens": answer.completion_tokens,
                "seconds": round(answer.seconds, 2),
            }
            out.write(json.dumps(written, ensure_ascii=False) + "\n")
            out.flush()
            print(row["arm"], row["case"], row["turn"], written["seconds"], flush=True)


def fields(output: str) -> dict[str, str]:
    said = json.loads(output)
    found = {name: said.get(name, "") for name in ("incidentType", "riskLevel", "templateId", "uncertainty")}
    return found | {f["field"]: f["value"] for f in said["findings"]}


def count(path: Path) -> None:
    said: dict[tuple[str, int], list[dict[str, str]]] = defaultdict(list)
    for row in rows(path):
        said[row["arm"], row["case"]].append(fields(row["output"]))
    report: Row = {}
    for arm in ("real-ids", "alias"):
        mine = {case: answers for (name, case), answers in said.items() if name == arm}
        shaken = {
            case: sorted(k for k in set().union(*answers) if len({a.get(k) for a in answers}) > 1)
            for case, answers in mine.items()
        }
        everything = [a for answers in mine.values() for a in answers]
        responses = [a for a in everything if a["templateId"].startswith("waf-rule-")]
        report[arm] = {
            "answers": len(everything),
            "shakenCases": sum(bool(names) for names in shaken.values()),
            "shakenFields": dict(Counter(name for names in shaken.values() for name in names)),
            "byCase": shaken,
            "templates": dict(Counter(a["templateId"] for a in everything)),
            "uncertainty": dict(Counter(a["uncertainty"] for a in everything)),
            "responses": len(responses),
            "responsesHigh": sum(a["uncertainty"] == "HIGH" for a in responses),
        }
    report["repeatDiffers"] = [
        case for (arm, case), answers in said.items() if arm == "repeat" and answers[0] != said["real-ids", case][0]
    ]
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    command, target = sys.argv[1], Path(sys.argv[2])
    {"ask": ask, "count": count}[command](target)
