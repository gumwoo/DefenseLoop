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


def rows(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def main() -> None:
    truths = {row["incidentId"]: row for row in rows(GOLDEN / "incidents.jsonl") if row["split"] == "validation"}
    logs = {row["id"]: json.loads(row["content"]) for row in rows(GOLDEN / "evidence.jsonl")}
    result: dict[str, Any] = {}
    correct: dict[str, set[str]] = {}
    for group in ("no-rag", "rag"):
        types: dict[str, Counter[str]] = {"passed": Counter(), "blocked": Counter()}
        templates: Counter[str] = Counter()
        documents_only: Counter[str] = Counter()
        missed: Counter[str] = Counter()  # 통과한 공격에 고른 대응
        read_as_blocked: Counter[str] = Counter()  # 통과한 요청을 막힌 것으로 적은 판단
        no_rule = repeated = 0
        correct[group] = set()
        for row in rows(HERE / f"results/validation-{group}/results.jsonl"):
            answer, truth = json.loads(row["output"]), truths[row["incidentId"]]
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
            "passedButReadAsBlocked": read_as_blocked,
            "answeredNoRuleThoughMatched": no_rule,
            "repeatedAField": repeated,
            "findingsCitingOnlyDocuments": documents_only,
        }
    result["templateCorrect"] = {
        "both": len(correct["no-rag"] & correct["rag"]),
        "onlyWithoutSearch": len(correct["no-rag"] - correct["rag"]),
        "onlyWithSearch": len(correct["rag"] - correct["no-rag"]),
        "neither": len(truths) - len(correct["no-rag"] | correct["rag"]),
    }
    text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    (HERE / "results/breakdown.json").write_text(text, encoding="utf-8", newline="\n")
    print(text)


if __name__ == "__main__":
    main()
