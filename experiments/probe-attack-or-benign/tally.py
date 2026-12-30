"""학습한 모델이 공격과 정상을 무엇을 보고 가르는지, 이미 있는 기록과 ask.py의 결과를 센다. 모델은 부르지 않는다.

저장소 루트에서 실행: uv run --project services/agent python experiments/probe-attack-or-benign/tally.py
results/summary.json에 쓴다. 고정 테스트, hold-out, 외부 시험 세트의 답과 정답은 세지 않는다.
"""

import json
import math
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from math import comb
from pathlib import Path
from statistics import median
from typing import Any

HERE = Path(__file__).parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "eval"))

import ask  # noqa: E402
from score import load_split, read_cases  # noqa: E402

COMPARED = ROOT / "experiments/run-a4-a5-gpu"
MODELS = {
    "base": "Qwen--Qwen3-4B-Instruct-2507",
    "s1-v2": "a5-s1-v2-bb4934c16481",
    "s1-v3": "a5-s1-v3-72a311268751",
}
TIMES = (1, 2, 3)
BENIGN = "WAF_FALSE_POSITIVE"
Row = dict[str, Any]


def rows(path: Path) -> list[Row]:
    with path.open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def share(flags: Iterable[bool]) -> str:
    found = list(flags)
    return f"{sum(found)}/{len(found)}"


def grouped(items: Iterable[Any], key: Callable[[Any], str]) -> dict[str, list[Any]]:
    found: dict[str, list[Any]] = defaultdict(list)
    for item in items:
        found[key(item)].append(item)
    return dict(sorted(found.items()))


def few_or_many(rules: Iterable[str]) -> str:
    count = len(set(rules) - {"none"})
    return "3개 이상" if count >= 3 else "2개 이하"


def validation() -> list[Row]:
    """검증 사건마다 정답, 규칙, 모델이 세 번 가운데 공격이라고 한 횟수."""
    truths = {t.incident_id: t for t in load_split(ROOT / "eval/golden-v1/main", "validation").incidents}
    said: dict[str, Counter[str]] = {model: Counter() for model in MODELS}
    for model, name in MODELS.items():
        for time in TIMES:
            path = COMPARED / f"results/validation-{name}-ids-{time}/results.jsonl"
            for case in read_cases(path, list(truths.values())):
                if case.answer is None:
                    raise ValueError("답이 없는 사건은 세지 않는다")
                said[model][case.truth.incident_id] += case.answer.incidentType.value != BENIGN
    return [
        {
            "id": id_,
            "attack": truth.incident_type.value != BENIGN,
            "wafDecision": dict(truth.findings)["wafDecision"],
            "rules": dict(truth.findings)["matchedRule"].split(","),
            "said": {model: said[model][id_] for model in MODELS},
        }
        for id_, truth in truths.items()
    ]


def records(version: str) -> list[Row]:
    """실제로 학습한 레코드. 학습 때 validation으로 떼어 둔 그룹은 뺀다."""
    run = json.loads((ROOT / f"experiments/run-lora-gpu/results/full-{version}-result.json").read_text("utf-8"))[
        "train"
    ]
    held = {group["group"] for group in run["data"]["validation"]}
    found = []
    for row in rows(ROOT / f"training/{version}/records.jsonl"):
        facts = {finding["field"]: finding["value"] for finding in row["answer"]["findings"]}
        if row["group"] not in held:
            found.append(
                {
                    "attack": row["basis"]["label"] == "attack",
                    "wafDecision": facts["wafDecision"],
                    "rules": facts["matchedRule"].split(","),
                }
            )
    if len(found) != run["trainedRecords"]:
        raise ValueError("학습한 레코드 수가 기록과 다르다")
    return found


def right(cases: list[Row]) -> Row:
    """세 번 가운데 두 번 이상 한 답이 공격인지 정상인지를 맞힌 사건 수."""
    return {
        name: {model: share((c["said"][model] >= 2) == c["attack"] for c in some) for model in MODELS}
        for name, some in grouped(
            (c for c in cases if c["wafDecision"] in ("matched", "content")),
            lambda c: f"{'통과함' if c['wafDecision'] == 'matched' else '막힘'}, {'공격' if c['attack'] else '정상'}",
        ).items()
    }


def trained_with(learned: list[Row], decision: str, rules: Iterable[str]) -> Row:
    same = [r["attack"] for r in learned if r["wafDecision"] == decision and set(r["rules"]) == set(rules)]
    return {"attack": sum(same), "benign": len(same) - sum(same)}


def missed(cases: list[Row], learned: dict[str, list[Row]]) -> list[Row]:
    """공격을 정상이라고 한 횟수를 판정과 규칙 묶음으로 나누고, 같은 묶음이 학습에 몇 건 있었는지 붙인다."""
    found = []
    for name, some in grouped(
        (c for c in cases if c["attack"]), lambda c: f"{c['wafDecision']} {','.join(c['rules'])}"
    ).items():
        times = {model: sum(3 - c["said"][model] for c in some) for model in MODELS}
        if any(times.values()):
            decision, rules = name.split(" ")
            trained = {version: trained_with(learned[version], decision, rules.split(",")) for version in learned}
            found.append(
                {"wafDecision": decision, "rules": rules, "incidents": len(some), "times": times, "trained": trained}
            )
    return found


def by_rule_count(cases: list[Row]) -> Row:
    """통과한 검증 사건에서 규칙의 수에 따라 공격이라고 답한 비율. 사건마다 세 번 물은 것을 모두 센다."""
    passed = [case for case in cases if case["wafDecision"] in ("matched", "pass")]
    return {
        f"{'공격' if attack else '정상'}, 규칙 {name}": {"incidents": len(some)}
        | {model: f"{sum(c['said'][model] for c in some)}/{3 * len(some)}" for model in MODELS}
        for attack in (True, False)
        for name, some in grouped(
            (c for c in passed if c["attack"] == attack), lambda c: few_or_many(c["rules"])
        ).items()
    }


def by_training(cases: list[Row], learned: list[Row]) -> Row:
    """같은 판정과 규칙 묶음이 학습에서 어느 쪽에 있었는지에 따라, 공격인지 정상인지를 맞힌 비율."""
    seen: dict[tuple[str, frozenset[str]], set[bool]] = defaultdict(set)
    for record in learned:
        seen[record["wafDecision"], frozenset(record["rules"])].add(record["attack"])
    names = {
        frozenset[bool](): "처음 봄",
        frozenset([True]): "공격에만",
        frozenset([False]): "정상에만",
        frozenset([True, False]): "양쪽에",
    }

    def cell(case: Row) -> str:
        sides = frozenset(seen.get((case["wafDecision"], frozenset(case["rules"])), set()))
        return f"{'공격' if case['attack'] else '정상'}, 학습에서 {names[sides]}"

    return {
        name: {"incidents": len(some)}
        | {
            model: f"{sum(c['said'][model] if c['attack'] else 3 - c['said'][model] for c in some)}/{3 * len(some)}"
            for model in MODELS
        }
        for name, some in grouped((c for c in cases if c["wafDecision"] in ("matched", "content")), cell).items()
    }


def passed_records(learned: list[Row]) -> Row:
    """학습한 레코드 가운데 통과한 것을 규칙의 수와 라벨로 센다. 판정을 모르는 것은 검증 사건과 같이 뺀다."""
    passed = [record for record in learned if record["wafDecision"] in ("matched", "pass")]
    return {
        name: {"attack": sum(r["attack"] for r in some), "benign": sum(not r["attack"] for r in some)}
        for name, some in grouped(passed, lambda r: few_or_many(r["rules"])).items()
    }


def left_out() -> Row:
    """학습에서 뺀 통과한 공격을 규칙의 수로 센다. 정답 세트의 train 행만 읽는다."""
    truths = {
        row["incidentId"]: row for row in rows(ROOT / "eval/golden-v1/main/incidents.jsonl") if row["split"] == "train"
    }
    rules = [
        truths[row["incidentId"]]["findings"]["matchedRule"].split(",")
        for row in rows(ROOT / "training/s1-v3/excluded.jsonl")
        if row["run"] == "observe" and row["incidentType"] != BENIGN and row["incidentId"] in truths
    ]
    return dict(Counter(map(few_or_many, rules))) | {"942100 하나": sum(some == ["942100"] for some in rules)}


def losses(version: str) -> Row:
    """epoch마다의 토큰 평균 loss. 0번째 validation loss는 학습하기 전의 값이다."""
    run = json.loads((ROOT / f"experiments/run-lora-gpu/results/full-{version}-result.json").read_text("utf-8"))[
        "train"
    ]
    steps = len(run["losses"]) // 3
    train = [round(sum(run["losses"][i * steps : (i + 1) * steps]) / steps, 5) for i in range(3)]
    return {"train": train, "validation": [round(value, 5) for value in run["validationLosses"]]}


def judged(found: list[Row]) -> Row:
    """맞힌 수와, 두 토큰 가운데 하나를 고르는 것으로 본 판단만의 loss. 반반으로 찍으면 0.69다."""
    signed = [row["lean"] if row["attack"] else -row["lean"] for row in found]
    loss = sum(math.log1p(math.exp(-x)) for x in signed) / len(signed)
    return {"right": share(x > 0 for x in signed), "loss": round(loss, 2)}


def auc(attack: list[float], benign: list[float]) -> float:
    """공격 하나와 정상 하나를 뽑았을 때 공격의 값이 더 클 확률."""
    wins = sum((a > b) + 0.5 * (a == b) for a in attack for b in benign)
    return round(wins / (len(attack) * len(benign)), 2)


def leaning(found: list[Row]) -> Row:
    attack, benign = ([row["lean"] for row in found if row["attack"] == side] for side in (True, False))
    return {
        "attackSaidAttack": share(x > 0 for x in attack),
        "benignSaidAttack": share(x > 0 for x in benign),
        "meanAttack": round(sum(attack) / len(attack), 2),
        "meanBenign": round(sum(benign) / len(benign), 2),
        "auc": auc(attack, benign),
    }


def flipped(found: list[Row], one: str, other: str) -> Row:
    """같은 값에서 규칙만 바꿨을 때 뒤집힌 수. p는 양쪽 부호 검정이다."""
    lean = {(row["value"], row["rules"]): row["lean"] for row in found}
    every = {row["value"] for row in found}
    up = sum(lean[v, one] <= 0 < lean[v, other] for v in every)
    down = sum(lean[v, other] <= 0 < lean[v, one] for v in every)
    tail = sum(comb(up + down, k) for k in range(min(up, down) + 1)) / 2 ** (up + down)
    return {
        "values": len(every),
        "toAttack": up,
        "toBenign": down,
        "p": float(f"{min(1.0, 2 * tail):.2g}"),
        "rose": sum(lean[v, other] > lean[v, one] for v in every),
        "meanChange": round(sum(lean[v, other] - lean[v, one] for v in every) / len(every), 2),
    }


def reproduced(found: list[Row], cases: list[Row], model: str) -> Row:
    """GPU 서버가 세 번 가운데 두 번 이상 한 답과 로컬의 답. 어긋나면 어느 쪽으로 어긋났는지도 센다."""
    said = {case["id"]: case["said"][model] >= 2 for case in cases}
    pairs = {
        name: [(said[r["incidentId"]], r["lean"] > 0) for r in some]
        for name, some in grouped(found, lambda r: r["wafDecision"]).items()
    }
    return {
        name: {
            "same": share(gpu == local for gpu, local in some),
            "gpuAttackLocalBenign": sum(gpu and not local for gpu, local in some),
            "gpuBenignLocalAttack": sum(local and not gpu for gpu, local in some),
        }
        for name, some in pairs.items()
    }


def repeated(found: list[Row], again: list[Row]) -> Row:
    """같은 질문을 두 번 했을 때 값이 얼마나 흔들리는지."""
    before = {(row["value"], row["rules"]): row["lean"] for row in found}
    moved = sorted(abs(row["lean"] - before[row["value"], row["rules"]]) for row in again)
    return {
        "questions": len(moved),
        "medianChange": round(median(moved), 3),
        "maxChange": round(moved[-1], 3),
        "signChanged": sum((row["lean"] > 0) != (before[row["value"], row["rules"]] > 0) for row in again),
    }


def main() -> None:
    cases = validation()
    learned = {version: records(version) for version in ("s1-v2", "s1-v3")}
    summary: Row = {
        "validation": {
            "incidents": len(cases),
            "right": right(cases),
            "attacksMissed": missed(cases, learned),
            "byTrainingSide": by_training(cases, learned["s1-v3"]),
            "passedByRuleCount": by_rule_count(cases),
        },
        "training": {
            "passed": passed_records(learned["s1-v3"]),
            "passedAttacksLeftOut": left_out(),
            "swapRules": {
                name: trained_with(learned["s1-v3"], decision, rules) for name, (decision, rules) in ask.SWAPS.items()
            },
            "loss": {version: losses(version) for version in learned},
        },
        "local": {},
    }
    for path in sorted((HERE / "results").glob("*.jsonl")):
        what, model = path.stem.split("-", 1)
        found = rows(path)
        if what in ("swap", "again"):
            summary["local"][path.stem] = {
                "conditions": {
                    name: leaning([r for r in found if r["rules"] == name])
                    for name in dict.fromkeys(r["rules"] for r in found)
                },
                "통과 942100 → 통과 3개": flipped(found, "통과 942100", "통과 3개"),
            }
        else:
            summary["local"][path.stem] = {
                name: leaning(some) for name, some in grouped(found, lambda r: r["wafDecision"]).items()
            }
            summary["local"][path.stem]["judged"] = {"all": judged(found)} | {
                name: judged(some) for name, some in grouped(found, lambda r: r["wafDecision"]).items()
            }
            if what == "control":
                summary["local"][path.stem]["comparedWithGpu"] = reproduced(found, cases, model)
    summary["local"]["repeat-s1-v3"] = repeated(
        *(rows(HERE / f"results/{name}-s1-v3.jsonl") for name in ("swap", "again"))
    )
    text = json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
    (HERE / "results/summary.json").write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    print(text)


if __name__ == "__main__":
    main()
