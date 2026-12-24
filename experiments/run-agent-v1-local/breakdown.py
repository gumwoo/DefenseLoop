"""검증 분할의 답이 어디서 틀렸는지 센다. 점수는 eval/score.py가 내고, 여기서는 점수표에 없는 것만 센다.

저장소 루트에서 실행:
  uv run --project services/agent python experiments/run-agent-v1-local/breakdown.py
"""

import json
from collections import Counter
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent
GOLDEN = HERE.parents[1] / "eval/golden-v1/main"
BLOCKED = ("content", "policy", "mixed", "other")
# 검색을 끔, 문서를 로그 뒤에 둠, 문서를 로그 앞에 둠. again은 앞의 둘을 새 순서와 같은 서버에서 다시 잰 것이다
GROUPS = ("no-rag", "rag", "rag-documents-first", "no-rag-again", "rag-again")
PAIRS = (
    ("no-rag", "rag"),
    ("rag", "rag-documents-first"),
    ("no-rag", "rag-documents-first"),
    ("rag-again", "rag-documents-first"),
    ("no-rag-again", "rag-documents-first"),
)


def rows(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def main() -> None:
    truths = {row["incidentId"]: row for row in rows(GOLDEN / "incidents.jsonl") if row["split"] == "validation"}
    logs = {row["id"]: json.loads(row["content"]) for row in rows(GOLDEN / "evidence.jsonl")}
    result: dict[str, Any] = {}
    correct: dict[str, set[str]] = {}
    answers: dict[str, dict[str, dict[str, Any]]] = {}
    kind_of: dict[str, str] = {}
    for group in GROUPS:
        types: dict[str, Counter[str]] = {"passed": Counter(), "blocked": Counter()}
        templates: Counter[str] = Counter()
        documents_only: Counter[str] = Counter()
        missed: Counter[str] = Counter()  # 통과한 공격에 고른 대응
        read_as_blocked: Counter[str] = Counter()  # 통과한 요청을 막힌 것으로 적은 판단
        kinds: dict[str, Counter[str]] = {}  # 정답의 종류마다 고른 대응
        manual: Counter[str] = Counter()  # 사람에게 넘기는 것이 정답인 사건에 고른 대응
        no_rule = repeated = 0
        correct[group] = set()
        answers[group] = {}
        for row in rows(HERE / f"results/validation-{group}/results.jsonl"):
            answer, truth = json.loads(row["output"]), truths[row["incidentId"]]
            answers[group][row["incidentId"]] = answer
            given = set(truth["evidenceIds"])
            passed = all(logs[id_]["action"] == "ALLOW" for id_ in given)
            types["passed" if passed else "blocked"][answer["incidentType"]] += 1
            if passed:
                said = {(f["field"], f["value"]) for f in answer["findings"]}
                wrong_decision = bool({("wafDecision", value) for value in BLOCKED} & said)
                right = answer["incidentType"] == truth["incidentType"] and answer["templateId"] in truth["templateIds"]
                read_as_blocked["wafDecision"] += wrong_decision
                read_as_blocked["wafDecisionButTypeAndTemplateRight"] += wrong_decision and right
                read_as_blocked["mitigationVerified"] += ("mitigationVerified", "true") in said
                if truth["incidentType"] == "WAF_MISS":
                    missed[answer["templateId"]] += 1
            templates[answer["templateId"]] += 1
            kind_of[row["incidentId"]] = f"{truth['incidentType']}/{'passed' if passed else 'blocked'}"
            kind = kinds.setdefault(kind_of[row["incidentId"]], Counter())
            kind.update({"incidents": 1, answer["templateId"]: 1})
            kind["templateRight"] += answer["templateId"] in truth["templateIds"]
            kind["incidentTypeRight"] += answer["incidentType"] == truth["incidentType"]
            if truth["templateIds"] == ["MANUAL_REQUIRED"]:
                manual[answer["templateId"]] += 1
            if answer["templateId"] in truth["templateIds"]:
                correct[group].add(row["incidentId"])
            for finding in answer["findings"]:
                if not given & set(finding["evidenceIds"]):
                    documents_only[finding["field"]] += 1
            fields = [finding["field"] for finding in answer["findings"]]
            repeated += len(fields) != len(set(fields))
            if truth["findings"]["matchedRule"] != "none":
                no_rule += ("matchedRule", "none") in {(f["field"], f["value"]) for f in answer["findings"]}
        result[group] = {
            "incidentTypeByAction": types,
            "templateId": templates,
            "templateIdForPassedAttacks": missed,
            "templateIdByKind": dict(sorted(kinds.items())),
            "templateIdWhenManualIsRight": manual,
            "passedButReadAsBlocked": read_as_blocked,
            "answeredNoRuleThoughMatched": no_rule,
            "repeatedAField": repeated,
            "findingsCitingOnlyDocuments": documents_only,
        }
    result["templateCorrect"] = {
        f"{base} → {new}": {
            "both": len(correct[base] & correct[new]),
            "onlyBase": len(correct[base] - correct[new]),
            "onlyNew": len(correct[new] - correct[base]),
            "neither": len(truths) - len(correct[base] | correct[new]),
            "onlyBaseByKind": Counter(kind_of[id_] for id_ in sorted(correct[base] - correct[new])),
            "onlyNewByKind": Counter(kind_of[id_] for id_ in sorted(correct[new] - correct[base])),
        }
        for base, new in PAIRS
    }
    # 같은 것을 다른 서버에서 다시 물었을 때 답이 같은 사건의 수
    result["sameAnswerWhenAskedAgain"] = {
        group: {
            "whole": sum(answers[group][id_] == answers[f"{group}-again"][id_] for id_ in truths),
            **{
                key: sum(answers[group][id_][key] == answers[f"{group}-again"][id_][key] for id_ in truths)
                for key in ("templateId", "incidentType", "riskLevel")
            },
        }
        for group in ("no-rag", "rag")
    }
    # 사건을 보지 않고 늘 같은 대응을 골랐을 때 맞는 수
    result["alwaysTheSameTemplate"] = Counter(id_ for truth in truths.values() for id_ in truth["templateIds"])
    text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    (HERE / "results/breakdown.json").write_text(text, encoding="utf-8", newline="\n")
    print(text)


if __name__ == "__main__":
    main()
