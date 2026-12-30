import json
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path

import eval_v1
import pairs_v1
import pytest
import train_v1
from eval_v1 import Item

sys.path.insert(0, str(Path(__file__).parents[2] / "training"))
import train_lora

LAST_RUN = Path(__file__).parents[2] / "experiments" / "run-lora-gpu" / "results" / "full-s1-v3-result.json"


def one(split: str, label: str) -> Item:
    return next(item for item in pairs_v1.build_items() if (item.split, item.label) == (split, label))


def test_set_can_be_used_as_written() -> None:
    items = pairs_v1.build_items()
    assert pairs_v1.problems(items) == []
    counts = Counter((item.split, item.label) for item in items)
    assert counts == {
        ("train", "attack"): 36,
        ("train", "benign"): 34,
        ("validation", "attack"): 10,
        ("validation", "benign"): 7,
    }
    assert pairs_v1.predicted().keys() == {eval_v1.test_id(item) for item in items}


def test_values_near_another_split_are_reported() -> None:
    copied = replace(one("train", "attack"), split="validation")
    assert any("비슷하다" in p for p in pairs_v1.problems([*pairs_v1.build_items(), copied]))


@pytest.mark.parametrize("split", ["test", "holdout"])
def test_other_splits_are_refused(split: str) -> None:
    moved = replace(one("train", "benign"), split=split)
    assert any("밖의 분할" in p for p in pairs_v1.problems([moved]))


def test_normals_that_would_be_one_incident_are_refused() -> None:
    """메서드·경로가 같으면 값을 넣는 칸이 달라도 한 사건이다(로그인의 이메일과 비밀번호)."""
    slots = train_v1.SLOTS
    email = next(i for i in pairs_v1.build_items() if i.slot is slots["login"] and i.category == "942290")
    twin = replace(email, slot=slots["login-password"], value="Plum$year!7")
    assert any("한 사건" in p for p in pairs_v1.problems([*pairs_v1.build_items(), twin]))


def test_shapes_found_here_are_checked() -> None:
    attack, normal = one("train", "attack"), one("train", "benign")
    tilted = [x for n in range(4) for x in (replace(attack, value=f"It's {n}'"), replace(normal, value=f"plain {n}"))]
    accuracy = pairs_v1.shape_accuracy(tilted)
    assert accuracy["따옴표나 주석으로 끝남"] == accuracy["영어 축약형"] == 1.0


def test_shapes_found_here_stop_the_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pairs_v1, "shape_accuracy", lambda items: {"영어 축약형": 0.9})
    assert any("영어 축약형" in p for p in pairs_v1.problems(pairs_v1.build_items()))


def test_rule_order_does_not_hide_one_incident() -> None:
    first = next(i for i in pairs_v1.build_items() if i.label == "benign" and i.category == "941100+941160")
    twin = replace(first, category="941160+941100", value="Plum route 3")
    assert any("한 사건" in p for p in pairs_v1.problems([*pairs_v1.build_items(), twin]))


def test_normal_that_teaches_only_one_side_is_refused() -> None:
    alone = replace(one("train", "benign"), category="942100", value="5/5 or 4/5")
    assert any("짝을 둘 수 없는" in p for p in pairs_v1.problems([alone]))


def test_no_new_request_joins_the_records_held_for_validation() -> None:
    """검증에서 뗀 그룹에 새 레코드가 들어가면 지난 학습과 다른 레코드로 재게 된다."""
    last = json.loads(LAST_RUN.read_text(encoding="utf-8"))
    held = {row["group"] for row in last["train"]["data"]["validation"]}
    groups = [row["group"] for row in train_lora.read_records(train_lora.VALIDATION_FROM)]
    assert held == {groups[i] for i in train_lora.hold_out(groups, groups)}
    index = (pairs_v1.OUT / "requests.jsonl").read_text(encoding="utf-8").splitlines()
    assert held.isdisjoint(row["group"] for row in map(json.loads, index) if row["split"] == "train")
