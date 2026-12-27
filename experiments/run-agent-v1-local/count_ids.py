"""불확실성을 물을 때와 묻지 않을 때의 답을 ID 세 벌에서 견줘 센다. 방법과 판정은 README.md에 있다.

저장소 루트에서 실행:
  uv run --project services/agent python experiments/run-agent-v1-local/count_ids.py
"""

import json
from collections.abc import Iterator
from itertools import combinations
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent
GOLDEN = HERE.parents[1] / "eval/golden-v1/main/incidents.jsonl"
# 원래 ID로 먼저 잰 것(이미 본 결과라 판정에 넣지 않는다)과 새로 뽑은 두 벌
SETS = {"original": "", "ids-1": "-ids-1", "ids-2": "-ids-2"}
ARMS = ("asked", "dropped")
Row = dict[str, Any]


def rows(path: Path) -> Iterator[Row]:
    with path.open(encoding="utf-8") as lines:
        yield from map(json.loads, lines)


def answers(arm: str, suffix: str) -> dict[str, Row]:
    folder = HERE / "results" / f"validation-uncertainty-{arm}{suffix}"
    return {row["incidentId"]: json.loads(row["output"]) for row in rows(folder / "results.jsonl")}


def passed(said: dict[str, Row], truth: dict[str, Row], by_model: bool) -> dict[str, int]:
    """검증기를 지나 승인을 묻게 되는 대응. by_model이면 옛 규칙대로 모델이 쓴 값으로, 아니면 로그로 거절한다."""
    counted = {"right": 0, "wrong": 0, "rightRefused": 0}
    for id_, answer in said.items():
        if not answer["templateId"].startswith("waf-rule-"):
            continue
        right = answer["templateId"] in truth[id_]["templateIds"]
        # 검증 분할에서 로그만으로 정할 수 없는 사건은 정답의 wafDecision이 unknown인 사건이다.
        unclear = truth[id_]["findings"]["wafDecision"] == "unknown"
        if answer["uncertainty"] == "HIGH" if by_model else unclear:
            counted["rightRefused"] += right
        else:
            counted["right" if right else "wrong"] += 1
    return counted


def high_counts(said: dict[str, Row], truth: dict[str, Row]) -> dict[str, int]:
    """모델이 불확실성을 HIGH라고 쓴 답을, 고른 대응이 맞는지로 나눠 센다."""
    high = [id_ for id_ in truth if said[id_]["uncertainty"] == "HIGH"]
    right = sum(said[id_]["templateId"] in truth[id_]["templateIds"] for id_ in high)
    return {"right": right, "wrong": len(high) - right}


def main() -> None:
    truth = {row["incidentId"]: row for row in rows(GOLDEN) if row["split"] == "validation"}
    said = {(arm, name): answers(arm, suffix) for arm in ARMS for name, suffix in SETS.items()}
    if any(given.keys() != truth.keys() for given in said.values()):
        raise SystemExit("검증 분할 88건을 모두 물은 결과가 아니다.")

    def moved(one: tuple[str, str], other: tuple[str, str]) -> Row:
        """대응이 달라진 사건 수와, 그 가운데 one만 맞은 수와 other만 맞은 수"""
        differ = [id_ for id_ in truth if said[one][id_]["templateId"] != said[other][id_]["templateId"]]
        right = {
            key: sum(said[key][id_]["templateId"] in truth[id_]["templateIds"] for id_ in differ)
            for key in (one, other)
        }
        return {"changed": len(differ), "onlyFirstRight": right[one], "onlySecondRight": right[other]}

    report = {
        "right": {
            f"{arm} {name}": sum(said[arm, name][id_]["templateId"] in truth[id_]["templateIds"] for id_ in truth)
            for arm, name in said
        },
        "versionChanged": {name: moved(("asked", name), ("dropped", name)) for name in SETS},
        "idsChanged": {
            arm: {f"{one} -> {other}": moved((arm, one), (arm, other)) for one, other in combinations(SETS, 2)}
            for arm in ARMS
        },
        "validator": {
            name: {
                "askedModelDecides": passed(said["asked", name], truth, True),
                "askedLogDecides": passed(said["asked", name], truth, False),
                "droppedLogDecides": passed(said["dropped", name], truth, False),
            }
            for name in SETS
        },
        # 아래 둘은 재고 나서 더 센 값이다. 판정에는 쓰지 않았다.
        "modelSaysHigh": {
            **{name: high_counts(said["asked", name], truth) for name in SETS},
            "notTheSameInAllSets": sum(
                len({said["asked", name][id_]["uncertainty"] == "HIGH" for name in SETS}) > 1 for id_ in truth
            ),
        },
        "ruleChosenWhereNoActionIsRight": {
            f"{arm} {name}": sum(
                truth[id_]["templateIds"] == ["NO_ACTION"]
                and said[arm, name][id_]["templateId"].startswith("waf-rule-")
                for id_ in truth
            )
            for arm, name in said
        },
    }
    path = HERE / "results/count-ids.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
