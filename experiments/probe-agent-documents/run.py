"""문서를 함께 주면 답이 나빠지는 까닭이 순서, 길이, 내용 가운데 무엇인지 학습 분할로 가린다.

조건과 판정은 README.md에 있다.

저장소 루트에서 실행(모델 서버는 experiments/run-agent-v1-local/README.md처럼 띄운다):
  export MODEL_URL=http://127.0.0.1:11435/v1 MODEL_NAME=defenseloop-qwen3-4b
  uv run --project services/agent python experiments/probe-agent-documents/run.py ask
  uv run --project services/agent python experiments/probe-agent-documents/run.py count
"""

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Iterable
from itertools import zip_longest
from math import comb
from pathlib import Path
from typing import Any

from defenseloop_agent.analysis import analyze, prompt_version
from defenseloop_agent.generated.analysis_request import AnalysisRequest, EvidenceItem
from defenseloop_agent.model import NoAnswer, configured
from defenseloop_agent.search import SOURCE

HERE = Path(__file__).parent
ROOT = HERE.parents[1]
GOLDEN = ROOT / "eval/golden-v1/main"
INPUTS = ROOT / "experiments/run-agent-v1-local/inputs/train.jsonl"
# 사건과 상관없는 글. 공격, 규칙, 차단 같은 말이 없는 우리 문서를 골랐다.
UNRELATED = ROOT / "docs/troubleshooting/TS-006-ollama-localhost-two-seconds.md"
# 답이 나빠진 곳이 통과한 공격이라 여기를 많이 뽑는다. 나머지는 다른 곳이 나빠지지 않는지 보려는 것이다.
TAKE = {
    ("WAF_MISS", "passed"): 36,
    ("WEB_ATTACK_BLOCKED", "blocked"): 8,
    ("WAF_FALSE_POSITIVE", "passed"): 8,
    ("WAF_FALSE_POSITIVE", "blocked"): 8,
}
CONDITIONS = ("none", "after", "before", "unrelated", "after-again")


def rows(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def write(path: Path, lines: Iterable[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def by_hash(row: dict[str, Any]) -> str:
    return hashlib.sha256(row["incidentId"].encode()).hexdigest()


def picked() -> list[dict[str, Any]]:
    """지시문을 고칠 때 본 18건을 빼고, 종류마다 그룹을 돌아가며 뽑는다."""
    logs = {row["id"]: json.loads(row["content"]) for row in rows(GOLDEN / "evidence.jsonl")}
    truths = sorted((row for row in rows(GOLDEN / "incidents.jsonl") if row["split"] == "train"), key=by_hash)
    tuned: dict[tuple[str, ...], list[str]] = defaultdict(list)
    groups: dict[tuple[str, str], dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for truth in truths:
        kind = (truth["incidentType"], truth["findings"]["wafDecision"], truth["templateIds"][0])
        if len(tuned[kind]) < 2:
            tuned[kind].append(truth["incidentId"])
            continue
        passed = all(logs[id_]["action"] == "ALLOW" for id_ in truth["evidenceIds"])
        groups[truth["incidentType"], "passed" if passed else "blocked"][truth["group"]].append(truth)
    chosen = []
    for kind_, count in TAKE.items():
        turns = zip_longest(*(groups[kind_][name] for name in sorted(groups[kind_])))
        chosen += [truth | {"kind": "/".join(kind_)} for turn in turns for truth in turn if truth][:count]
    return sorted(chosen, key=by_hash)


def changed(asked: AnalysisRequest, condition: str, unrelated: str) -> AnalysisRequest:
    logs = [e for e in asked.evidence if e.source != SOURCE]
    documents = [e for e in asked.evidence if e.source == SOURCE]
    if condition == "none":
        return asked.model_copy(update={"evidence": logs})
    if condition == "before":
        return asked.model_copy(update={"evidence": documents + logs})
    if condition == "unrelated":
        other, start = [], 0
        for item in documents:
            text = unrelated[start : start + len(item.content)]
            other.append(EvidenceItem(id=item.id, source=item.source, content=text))
            start += len(item.content)
        return asked.model_copy(update={"evidence": logs + other})
    return asked.model_copy(update={"evidence": logs + documents})


def ask() -> None:
    model = configured()
    inputs = {row["incidentId"]: AnalysisRequest.model_validate(row) for row in rows(INPUTS)}
    unrelated = UNRELATED.read_text(encoding="utf-8")
    incidents = picked()
    environment = {
        "promptVersion": prompt_version(),
        "model": model.model,
        "seed": model.seed,
        "asked": len(incidents),
        "unrelatedSha256": hashlib.sha256(unrelated.encode()).hexdigest(),
    }
    write(HERE / "results/env.json", [json.dumps(environment, ensure_ascii=False, indent=2)])
    for condition in CONDITIONS:
        answers: list[dict[str, Any]] = []
        for incident in incidents:
            row: dict[str, Any] = {"incidentId": incident["incidentId"], "output": None}
            try:
                answer = analyze(model, changed(inputs[incident["incidentId"]], condition, unrelated))
                row |= {
                    "output": answer.text,
                    "promptTokens": answer.prompt_tokens,
                    "seconds": round(answer.seconds, 2),
                }
            except NoAnswer as error:
                if error.refused and not answers:
                    raise
                row["error"] = str(error)
            answers.append(row)
            write(HERE / f"results/{condition}.jsonl", (json.dumps(each, ensure_ascii=False) for each in answers))
        print(condition, len(answers), flush=True)


def decision(answer: dict[str, Any]) -> str:
    return ",".join(sorted({f["value"] for f in answer.get("findings", []) if f["field"] == "wafDecision"}))


def sign_test(one: int, other: int) -> float:
    """갈린 것이 반반으로 갈린다고 볼 때 이만큼 치우칠 확률(양쪽 부호 검정)."""
    differ = one + other
    return round(min(1.0, 2 * sum(comb(differ, k) for k in range(min(one, other) + 1)) / 2**differ), 4)


def count() -> None:
    truths = {row["incidentId"]: row for row in picked()}
    right: dict[str, dict[str, bool]] = {}
    attacks = [id_ for id_, truth in truths.items() if truth["incidentType"] == "WAF_MISS"]
    passed = [id_ for id_, truth in truths.items() if truth["kind"].endswith("/passed")]
    result: dict[str, Any] = {"picked": {}, "conditions": {}, "pairs": {}}
    for truth in truths.values():
        result["picked"][truth["kind"]] = result["picked"].get(truth["kind"], 0) + 1
    for condition in CONDITIONS:
        answers = rows(HERE / f"results/{condition}.jsonl")
        said: dict[str, dict[str, Any]] = {
            row["incidentId"]: json.loads(row["output"]) if row["output"] else {} for row in answers
        }
        right[condition] = {id_: said[id_].get("templateId") in truths[id_]["templateIds"] for id_ in truths}
        result["conditions"][condition] = {
            "missedPassedAttacks": sum(said[id_].get("templateId") == "NO_ACTION" for id_ in attacks),
            "rightTemplate": {
                kind: sum(right[condition][id_] for id_, truth in truths.items() if truth["kind"] == kind)
                for kind in result["picked"]
            },
            "templates": {
                kind: dict(
                    Counter(
                        said[id_].get("templateId", "답 없음") for id_, truth in truths.items() if truth["kind"] == kind
                    )
                )
                for kind in result["picked"]
            },
            "wafDecisionForPassed": dict(Counter(decision(said[id_]) for id_ in passed)),
            "rightWafDecisionForPassed": sum(
                decision(said[id_]) == truths[id_]["findings"]["wafDecision"] for id_ in passed
            ),
            "promptTokensMedian": sorted(row["promptTokens"] for row in answers if row["output"])[len(answers) // 2],
        }
    for base, new in (
        ("none", "after"),
        ("after", "before"),
        ("none", "unrelated"),
        ("unrelated", "after"),
        ("after", "after-again"),
        ("none", "before"),  # 재기 전에 정하지 않은 비교. README.md에 그렇게 적는다
    ):
        leaning: dict[str, int] = defaultdict(int)
        only_base = only_new = 0
        for id_ in attacks:
            difference = right[new][id_] - right[base][id_]
            only_base += difference < 0
            only_new += difference > 0
            leaning[truths[id_]["group"]] += difference
        # 같은 그룹의 사건은 비슷한 요청이라 따로 센 것보다 근거가 적다. 그룹마다 어느 쪽으로 기울었는지로도 센다
        groups_base = sum(each < 0 for each in leaning.values())
        groups_new = sum(each > 0 for each in leaning.values())
        result["pairs"][f"{base} → {new}"] = {
            "onlyBaseRight": only_base,
            "onlyNewRight": only_new,
            "signTestP": sign_test(only_base, only_new),
            "groupsForBase": groups_base,
            "groupsForNew": groups_new,
            "groupSignTestP": sign_test(groups_base, groups_new),
        }
    text = json.dumps(result, ensure_ascii=False, indent=2)
    write(HERE / "results/summary.json", [text])
    print(text)


def main() -> None:
    parser = argparse.ArgumentParser(description="문서를 주는 방법을 바꿔 가며 묻는다")
    parser.add_argument("command", choices=("ask", "count"))
    {"ask": ask, "count": count}[parser.parse_args().command]()


if __name__ == "__main__":
    main()
