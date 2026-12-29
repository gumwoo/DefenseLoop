"""분석 에이전트를 정답 세트의 학습·검증 사건에 돌린다. 방법과 결과는 README.md에 있다.

저장소 루트에서 실행:
  ollama create defenseloop-qwen3-4b -f experiments/run-agent-v1-local/Modelfile
  uv run --project services/agent python experiments/run-agent-v1-local/run.py prepare
  export MODEL_URL=http://127.0.0.1:11435/v1 MODEL_NAME=defenseloop-qwen3-4b
  uv run --project services/agent python experiments/run-agent-v1-local/run.py ask validation rag
  uv run --project services/agent python experiments/run-agent-v1-local/run.py ask validation no-rag

prepare는 Docker와 Ollama(bge-m3)가, ask는 Ollama가 필요하다. 정답은 읽지 않는다.
"""

import argparse
import json
import os
import random
import subprocess
import sys
import urllib.request
import uuid
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from statistics import median
from typing import Any

HERE = Path(__file__).parent
ROOT = HERE.parents[1]
AGENT = ROOT / "services/agent"
sys.path.insert(0, str(AGENT / "tests"))

from defenseloop_agent.analysis import add_knowledge, analyze, prompt_version, with_documents  # noqa: E402
from defenseloop_agent.embeddings import HttpEmbedder  # noqa: E402
from defenseloop_agent.generated.analysis_request import AnalysisRequest, EvidenceItem  # noqa: E402
from defenseloop_agent.knowledge import load  # noqa: E402
from defenseloop_agent.model import Model, NoAnswer, configured  # noqa: E402
from defenseloop_agent.search import SOURCE, connect, index  # noqa: E402
from postgres import migrated_database  # noqa: E402

EMBEDDING_URL = os.environ.get("EMBEDDING_URL", "http://127.0.0.1:11434/v1")
GOLDEN = ROOT / "eval/golden-v1/main"
# 고정 테스트와 hold-out은 비교군마다 한 번만 잰다. 여기서는 고를 수 없다.
SPLITS = ("train", "validation")
ASSETS = ["asset-juice-shop"]
TEMPLATES = ["waf-rule-block-v1", "waf-rule-count-v1", "NO_ACTION", "MANUAL_REQUIRED"]


def incidents(split: str) -> Iterator[AnalysisRequest]:
    """사건 ID와 준 근거의 ID만 읽는다."""
    evidence = {row["id"]: EvidenceItem.model_validate(row) for row in rows(GOLDEN / "evidence.jsonl")}
    for row in rows(GOLDEN / "incidents.jsonl"):
        if row["split"] == split:
            given = [evidence[id_] for id_ in row["evidenceIds"]]
            yield AnalysisRequest(incidentId=row["incidentId"], assets=ASSETS, templates=TEMPLATES, evidence=given)


def prepare(folder: Path, splits: Iterable[str]) -> None:
    attach_documents(folder, {split: incidents(split) for split in splits})


def attach_documents(folder: Path, sets: Mapping[str, Iterable[AnalysisRequest]]) -> str:
    """세트마다 문서를 찾아 붙여 쓰고, 문서의 버전을 준다."""
    embedder = HttpEmbedder(EMBEDDING_URL, "bge-m3")
    with migrated_database() as url, connect(url) as conn:
        indexed = index(conn, embedder, load(AGENT / "knowledge"))
        for split, asks in sets.items():
            found = [add_knowledge(conn, embedder, incident)[0] for incident in asks]
            write(folder / f"{split}.jsonl", (incident.model_dump_json() for incident in found))
            print(f"{split} {len(found)}건", flush=True)
    write(folder / "snapshot.txt", [indexed.snapshot])
    return indexed.snapshot


def renamed(asked: AnalysisRequest, pick: random.Random) -> tuple[AnalysisRequest, dict[str, str]]:
    """사건 ID와 로그 ID만 운영과 같은 모양으로 새로 뽑는다. 채점할 때 되돌리려고 새 ID마다 원래 ID를 함께 준다."""
    incident, first = str(uuid.UUID(int=pick.getrandbits(128), version=4)), pick.randrange(3000, 9900)
    logs = [e.model_copy(update={"id": f"ev-waf-{first + n}"}) for n, e in enumerate(asked.evidence)]
    names = {incident: asked.incidentId} | {new.id: old.id for new, old in zip(logs, asked.evidence, strict=True)}
    return asked.model_copy(update={"incidentId": incident, "evidence": logs}), names


@dataclass(frozen=True)
class Question:
    incident: str
    asked: AnalysisRequest
    names: dict[str, str]
    """새로 뽑은 ID마다 원래 ID. 새로 뽑지 않았으면 비어 있다."""
    documents: list[str]


def question(asked: AnalysisRequest, documents: bool, pick: random.Random | None) -> Question:
    """저장해 둔 입력의 순서와 상관없이 지금 에이전트가 두는 순서로 묻는다. pick이 있으면 ID를 새로 뽑는다."""
    found = [e for e in asked.evidence if e.source == SOURCE] if documents else []
    logs = asked.model_copy(update={"evidence": [e for e in asked.evidence if e.source != SOURCE]})
    names = dict[str, str]()
    if pick:
        logs, names = renamed(logs, pick)
    return Question(asked.incidentId, with_documents(logs, found), names, [e.id for e in found])


def answered(model: Model, question: Question) -> tuple[dict[str, Any], dict[str, Any]]:
    """한 번 묻고 결과 파일의 한 줄과 호출 기록을 준다. 새로 뽑은 ID는 원래 ID로 되돌린다."""
    answer = analyze(model, question.asked)
    output = answer.text
    for new, old in question.names.items():
        output = output.replace(json.dumps(new), json.dumps(old))
    call = {
        "model": answer.model,
        "finishReason": answer.finish_reason,
        "promptTokens": answer.prompt_tokens,
        "completionTokens": answer.completion_tokens,
        "seconds": round(answer.seconds, 2),
    }
    return result(question, output), sent(question) | call


def unanswered(question: Question, error: NoAnswer) -> tuple[dict[str, Any], dict[str, Any]]:
    return result(question, None), sent(question) | {"error": str(error)}


def result(question: Question, output: str | None) -> dict[str, Any]:
    return {"incidentId": question.incident, "output": output, "addedEvidenceIds": question.documents}


def sent(question: Question) -> dict[str, Any]:
    return {"incidentId": question.incident} | ({"askedAs": list(question.names)} if question.names else {})


def ask(split: str, group: str, name: str, limit: int | None, ids: int | None) -> None:
    model = configured()
    asks = [AnalysisRequest.model_validate(row) for row in rows(HERE / "inputs" / f"{split}.jsonl")][:limit]
    given = {e.id for asked in asks for e in asked.evidence if e.source == SOURCE}
    if old := given - {chunk.evidence_id for chunk in load(AGENT / "knowledge")}:
        raise SystemExit(f"입력에 지금 문서에 없는 조각이 {len(old)}개 있다. prepare를 다시 돌린다.")

    server = model.base_url.removesuffix("/v1")
    folder = HERE / "results" / name
    environment = {
        "date": datetime.now().astimezone().date().isoformat(),
        "split": split,
        "group": group,
        "promptVersion": prompt_version(),
        "knowledge": (HERE / "inputs/snapshot.txt").read_text(encoding="utf-8").strip(),
        "ollama": get(f"{server}/api/version")["version"],
        "model": next(m for m in get(f"{server}/api/tags")["models"] if m["name"].startswith(model.model)),
        "temperature": 0,
        "seed": model.seed,
        "maxTokens": model.max_tokens,
    }
    if ids is not None:
        environment["ids"] = ids
    pick = None if ids is None else random.Random(ids)
    write(folder / "env.json", [json.dumps(environment, ensure_ascii=False, indent=2)])

    results, calls = list[dict[str, Any]](), list[dict[str, Any]]()
    for asked in asks:
        now = question(asked, group == "rag", pick)
        try:
            row, call = answered(model, now)
        except NoAnswer as error:
            if error.refused and not calls:  # 설정이 틀렸다. 뒤에서 거절되는 것은 그 사건의 입력이 길어서일 수 있다
                raise
            row, call = unanswered(now, error)
        results.append(row)
        calls.append(call)
        # 오래 걸리므로 도중에 멈춰도 받은 답이 남게 한다.
        write(folder / "results.jsonl", (json.dumps(row, ensure_ascii=False) for row in results))
        write(folder / "calls.jsonl", (json.dumps(row) for row in calls))
        print(len(calls), call, flush=True)

    environment |= {"loadedModel": get(f"{server}/api/ps")["models"], "gpu": gpu(), "calls": summary(calls)}
    write(folder / "env.json", [json.dumps(environment, ensure_ascii=False, indent=2)])


def summary(calls: list[dict[str, Any]]) -> dict[str, Any]:
    answered = [call for call in calls if "error" not in call]
    seconds = sorted(call["seconds"] for call in answered)
    return {
        "asked": len(calls),
        "noAnswer": len(calls) - len(answered),
        "cutOff": sum(call["finishReason"] != "stop" for call in answered),
        "promptTokensMax": max((call["promptTokens"] for call in answered), default=None),
        "completionTokensMax": max((call["completionTokens"] for call in answered), default=None),
        "secondsMedian": median(seconds) if seconds else None,
        "secondsMax": seconds[-1] if seconds else None,
    }


def rows(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as lines:
        yield from map(json.loads, lines)


def write(path: Path, lines: Iterable[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def get(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url) as response:
        answer: dict[str, Any] = json.load(response)
        return answer


def gpu() -> str:
    asked = ["nvidia-smi", "--query-gpu=name,memory.used,memory.total", "--format=csv,noheader"]
    return subprocess.run(asked, capture_output=True, text=True, check=True).stdout.strip()


def main() -> None:
    parser = argparse.ArgumentParser(description="분석 에이전트를 학습·검증 사건에 돌린다")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare")
    asking = commands.add_parser("ask")
    asking.add_argument("split", choices=SPLITS)
    asking.add_argument("group", choices=("rag", "no-rag"))
    asking.add_argument("--name", help="결과 폴더. 없으면 <분할>-<비교군>")
    asking.add_argument("--limit", type=int)
    asking.add_argument("--ids", type=int, help="사건 ID와 로그 ID를 이 수로 새로 뽑는다")
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(HERE / "inputs", SPLITS)
    else:
        # 일부만 물은 결과가 전체 결과를 덮지 않게 폴더를 나눈다.
        part = f"-first-{args.limit}" if args.limit else ""
        ask(args.split, args.group, args.name or f"{args.split}-{args.group}{part}", args.limit, args.ids)


if __name__ == "__main__":
    main()
