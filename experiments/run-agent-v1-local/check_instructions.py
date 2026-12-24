"""지시문의 규칙을 그대로 계산해 학습·검증 분할의 정답과 견준다. 모델을 부르지 않는다.

지시문이나 기준서를 고치면 다시 돌린다.

저장소 루트에서 실행:
  uv run --project services/agent python experiments/run-agent-v1-local/check_instructions.py

사건 유형, 앱 영향, 차단 범위, 핵심 흐름은 정답의 값을 넣는다. 규칙만 보고는 정할 수 없는 값이다.
"""

import json
from collections import Counter
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent
GOLDEN = HERE.parents[1] / "eval/golden-v1/main"
SPLITS = ("train", "validation")
CONTENT = {"913", "930", "931", "932", "933", "934", "941", "942", "943", "944"}
LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
FALSE_POSITIVE = {("feature", "true"): 3, ("feature", "false"): 2, ("input", "true"): 2, ("input", "false"): 1}


def read_log(log: dict[str, Any]) -> tuple[str, str, bool]:
    """WAF 로그 하나의 wafDecision, matchedRule, 막혔는지"""
    stopped = log["stoppedBy"]
    rules = sorted({*log["matchedRules"], *([stopped] if stopped else [])} - {"949110", "980170"})
    kinds = {"content" if r[:3] in CONTENT else "policy" if r == "911100" else "unknown" for r in rules}
    blocked = log["action"] != "ALLOW"
    if "unknown" in kinds:
        decision = "unknown"
    elif not blocked:
        decision = "matched" if rules else "pass"
    elif not rules:
        decision = "other"
    elif kinds == {"content"} or (stopped or "")[:3] in CONTENT:
        decision = "content"
    else:
        decision = "policy" if kinds == {"policy"} else "mixed"
    return decision, ",".join(rules) or "none", blocked


def answer(truth: dict[str, Any], logs: list[dict[str, Any]]) -> dict[str, str]:
    ((decision, rules, blocked),) = {read_log(log) for log in logs}
    found, kind = truth["findings"], truth["incidentType"]
    if kind == "WEB_ATTACK_BLOCKED":
        level, template = 0, "NO_ACTION"
    elif kind == "WAF_MISS":
        level, template = (1 if found["appImpact"] == "none" else 3) - blocked, "waf-rule-block-v1"
    else:
        level = FALSE_POSITIVE[found["blockScope"], found["coreFlow"]] - (not blocked)
        template = "waf-rule-count-v1" if blocked else "NO_ACTION"
    impact_unknown = found.get("appImpact") == "unknown"
    if decision == "unknown" or (impact_unknown and decision in ("pass", "policy")):
        template = "MANUAL_REQUIRED"
    uncertainty = "HIGH" if template == "MANUAL_REQUIRED" else "MEDIUM" if impact_unknown else "LOW"
    return {
        "wafDecision": decision,
        "matchedRule": rules,
        "riskLevel": LEVELS[max(0, level)],
        "templateId": template,
        "uncertainty": uncertainty,
    }


def rows(name: str) -> list[dict[str, Any]]:
    with (GOLDEN / name).open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def main() -> None:
    truths = [row for row in rows("incidents.jsonl") if row["split"] in SPLITS]
    logs = {row["id"]: json.loads(row["content"]) for row in rows("evidence.jsonl")}
    wrong: Counter[tuple[str, ...]] = Counter()
    for truth in truths:
        expected = truth["findings"] | truth | {"templateId": truth["templateIds"][0]}
        reasons = ",".join(map(str, truth.get("manualReasons", [])))
        for field, value in answer(truth, [logs[id_] for id_ in truth["evidenceIds"]]).items():
            if value != expected[field]:
                wrong[field, truth["split"], truth["incidentType"], value, expected[field], reasons] += 1
    names = ("field", "split", "incidentType", "computed", "golden", "manualReasons")
    result = {
        "incidents": dict(Counter(truth["split"] for truth in truths)),
        "different": [dict(zip(names, key, strict=True)) | {"count": n} for key, n in sorted(wrong.items())],
    }
    text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    (HERE / "results/instructions-check.json").write_text(text, encoding="utf-8", newline="\n")
    print(text)


if __name__ == "__main__":
    main()
