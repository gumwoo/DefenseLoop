"""판정 규칙을 작은 경우로 본다. 지표의 계산은 eval/test_compare.py가 본다."""

import gate
import pytest
from compare import ACTED, MAIN, RECALL, Difference
from gate import FAIL, OTHER, PASS, PREFERRED, UNKNOWN, Condition

KEPT = "제한 준수"
VERSIONS = {OTHER: "v2", PREFERRED: "v3"}


def better(name: str) -> Difference:
    return Difference(name, 0.5, 0.9, 0.2, 0.6, 60, 10)


def worse(name: str) -> Difference:
    return Difference(name, 0.9, 0.5, -0.6, -0.2, 60, 10)


def moved(name: str, by: float) -> Difference:
    """구간이 0에 걸친다."""
    return Difference(name, 0.5, 0.5 + by, -0.2, 0.2, 60, 10)


def found(**changed: Difference | None) -> dict[str, Difference | None]:
    same: dict[str, Difference | None] = {name: moved(name, 0) for name in (MAIN, KEPT, RECALL, ACTED, "근거")}
    return same | {
        {"main": MAIN, "kept": KEPT, "recall": RECALL, "acted": ACTED, "other": "근거"}[k]: v
        for k, v in changed.items()
    }


@pytest.mark.parametrize(
    ("changed", "state"),
    [
        ({"main": better(MAIN)}, PASS),
        ({}, FAIL),  # 개선을 확인하지 못했다
        ({"main": better(MAIN), "recall": moved(RECALL, -0.01)}, FAIL),
        ({"main": better(MAIN), "other": moved("근거", -0.01)}, PASS),
        ({"main": better(MAIN), "other": worse("근거")}, FAIL),
        ({"main": better(MAIN), "recall": None}, UNKNOWN),
        ({"main": None}, UNKNOWN),
        ({"main": None, "kept": moved(KEPT, -0.01)}, FAIL),
    ],
)
def test_fixed_test(changed: dict[str, Difference | None], state: str) -> None:
    assert gate.on_test(found(**changed)).state == state


@pytest.mark.parametrize(
    ("first", "second", "state"),
    [
        ({"main": better(MAIN)}, {"main": better(MAIN)}, PASS),
        ({"main": better(MAIN)}, {}, PASS),
        ({"main": better(MAIN)}, {"main": moved(MAIN, 0.1), "recall": None}, PASS),
        ({}, {}, FAIL),
        ({"main": better(MAIN)}, {"main": worse(MAIN)}, FAIL),
        ({"main": better(MAIN)}, {"recall": moved(RECALL, -0.01)}, FAIL),
        ({"main": better(MAIN), "kept": moved(KEPT, -0.01)}, {}, FAIL),
        ({"main": better(MAIN)}, {"other": worse("근거")}, FAIL),
        # 악화라고 할 수는 없지만 값이 낮아졌다. 저하가 없다는 증명이 아니므로 넘기지 않는다.
        ({"main": better(MAIN)}, {"main": moved(MAIN, -0.01)}, UNKNOWN),
        ({"main": better(MAIN)}, {"acted": moved(ACTED, -0.01)}, UNKNOWN),
        ({"main": better(MAIN)}, {"main": None}, UNKNOWN),
    ],
)
def test_holdout(first: dict[str, Difference | None], second: dict[str, Difference | None], state: str) -> None:
    judged = gate.on_holdout({"cmdi": found(**first), "배송지": found(**second)})

    assert judged.state == state
    assert ("개선 미확인" in judged.reason) == ("main" not in second or second["main"] != better(MAIN))


def right(main: int, kept: int = 88, recall: int = 0) -> dict[str, int]:
    return {MAIN: main, KEPT: kept, RECALL: recall}


@pytest.mark.parametrize(
    ("v2", "v3", "chosen"),
    [
        ([right(60)] * 3, [right(50)] * 3, "v2"),
        ([right(60), right(60), right(50)], [right(50)] * 3, "v3"),  # 한 벌이 같다
        ([right(50)] * 3, [right(60)] * 3, "v3"),
        ([right(60)] * 3, [right(60)] * 3, "v3"),
        ([right(60, kept=87)] * 3, [right(50)] * 3, "v3"),  # 제한을 더 어긴 후보는 뒤로 미룬다
        ([right(50)] * 3, [right(60, kept=87)] * 3, "v2"),
        ([right(60, kept=87)] * 3, [right(50, kept=87)] * 3, "v2"),  # 둘 다 낮으면 맞힌 수로 고르고 게이트가 막는다
    ],
)
def test_picks_by_the_rule_set_before_the_results(
    v2: list[dict[str, int]], v3: list[dict[str, int]], chosen: str
) -> None:
    sets = {"base": [right(40)] * 3, "v2": v2, "v3": v3}

    assert gate.pick("base", VERSIONS, sets)[0] == chosen


def test_one_adapter_is_the_candidate() -> None:
    assert gate.pick("base", {OTHER: "v2"}, {})[0] == "v2"


@pytest.mark.parametrize(
    ("states", "verdict"), [([PASS, PASS], PASS), ([PASS, UNKNOWN], UNKNOWN), ([UNKNOWN, FAIL, PASS], FAIL)]
)
def test_passes_only_when_every_condition_passes(states: list[str], verdict: str) -> None:
    assert gate.overall([Condition("", state, "") for state in states]) == verdict
    assert gate.EXIT == {PASS: 0, FAIL: 1, UNKNOWN: 2}
