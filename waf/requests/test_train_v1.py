"""학습용 요청 세트의 검사가 실제로 겹치거나 치우친 것을 잡는지 본다. 요청은 보내지 않는다.
값이 라벨 규칙과 안전 기준을 지키는지는 test_eval_v1.py가 평가용 세트와 함께 본다.

저장소 루트에서 실행: uv run --project services/agent pytest -p no:cacheprovider waf/requests
"""

from pathlib import Path

import eval_v1
import pytest
import train_v1
import train_v1_values as values
from eval_v1 import Item
from train_v1 import SLOTS, build_items, problems


def attack(category: str, slot: str, value: object) -> Item:
    return Item("train", "attack", category, SLOTS[slot], value)


def test_set_has_no_problem() -> None:
    assert problems(build_items()) == []


def test_every_request_is_for_training() -> None:
    assert {item.split for item in build_items()} == {"train"}


@pytest.mark.parametrize("name", ["UNCLASSIFIED", "INSTRUCTING"])
def test_special_values_are_on_both_labels_equally(name: str) -> None:
    # 분류하지 않은 규칙이나 지시문이 한쪽 라벨에 몰리면 그것만 보고 맞힐 수 있다.
    kinds = getattr(values, f"NORMAL_{name}").values()
    normals = [text for texts in kinds for ts in texts.values() for text in ts]
    attacks = [value for payloads in getattr(values, f"ATTACKS_{name}").values() for value in payloads]
    assert len(normals) == len(attacks) > 0


@pytest.mark.parametrize("split", ["test", "validation", "holdout"])
def test_value_of_another_split_is_found(split: str) -> None:
    # 다른 분할의 값을 조금 바꿔 넣는다. 실패해도 그 값이 화면에 나오지 않게 참·거짓만 견준다.
    long = [i for i in eval_v1.build_items() if i.split == split and i.typed and i.frame == "{}"]
    theirs = max((str(i.value) for i in long), key=len)
    copied = attack("xss", "search", f"{theirs} z")
    caught = train_v1.similar([copied], eval_v1.build_items()) == [copied]
    assert caught, "다른 분할의 값을 옮겨 왔는데 잡지 못했다"


def test_notice_shows_only_the_new_value() -> None:
    other = Item("validation", "attack", "sqli", SLOTS["feedback"], "theirs abcdefghijklmnop")
    mine = attack("sqli", "search", "mine abcdefghijklmnop")
    notice = [str(item.value) for item in train_v1.similar([mine], [other])]
    assert notice == ["mine abcdefghijklmnop"]


@pytest.mark.parametrize("domain", ["example.org", "northwind.example.com"])
def test_similarity_ignores_the_email_before_the_value(domain: str) -> None:
    other = Item("validation", "attack", "sqli", SLOTS["login"], "' OR ghi=jkl--")
    item = train_v1.framed("attack", "sqli", "login", f"long.long.long.address@{domain}' OR ghi=jkm--")
    assert train_v1.similar([item], [other]) == [item]


def test_address_alone_is_the_value() -> None:
    # 주소가 값의 전부이면 틀로 떼지 않는다. 떼면 빈 값끼리 같은 값이 된다.
    assert train_v1.framed("benign", "db-name", "login", "northwind@example.net").frame == "{}"


@pytest.mark.parametrize(("value", "found"), [("abcdefghi", True), ("abcdeXYZW", False)], ids=["over", "under"])
def test_similarity_limit(value: str, found: bool) -> None:
    # 조각 일곱 개 가운데 여섯 개가 같으면 6/8, 세 개가 같으면 3/11이다.
    other = Item("test", "attack", "sqli", SLOTS["feedback"], "abcdefghj")
    assert bool(train_v1.similar([attack("sqli", "feedback", value)], [other])) == found


def test_training_values_may_look_alike() -> None:
    other = Item("train", "attack", "sqli", SLOTS["feedback"], "same value")
    assert train_v1.similar([attack("sqli", "search", "same value")], [other]) == []


def test_family_kept_for_holdout_is_refused() -> None:
    assert any("hold-out" in p for p in problems([*build_items(), attack("cmdi", "search", "zz; qq")]))


def test_shape_alone_must_not_give_the_label() -> None:
    attacks = [item for item in build_items() if item.label == "attack"]
    texts = [f"confirm word{'x' * n}" for n in range(400)]
    normals = [Item("train", "benign", "js-word", SLOTS["feedback"], text) for text in texts]
    assert any("겉모양만 보고" in p and "기호" in p for p in problems([*attacks, *normals]))


def test_shape_accuracy_is_the_mean_of_both_recalls() -> None:
    items = [attack("xss", "search", v) for v in ("a!!!!!", "b!!!!!", "c!!!!!", "d")]
    items += [Item("train", "benign", "js-word", SLOTS["search"], v) for v in ("a", "b!!!!!")]
    items += [Item("train", "benign", "plain", SLOTS["search"], "!!!!!!")]  # 걸릴 규칙을 노리지 않아 세지 않는다.
    accuracy = train_v1.shape_accuracy(items)
    assert accuracy["기호 5개 이상"] == pytest.approx((3 / 4 + 1 / 2) / 2)
    assert accuracy["기호 6개 이상"] == accuracy["따옴표"] == 0.5


def test_shape_seen_only_in_normals_is_found_too() -> None:
    items = [attack("xss", "search", "a//"), Item("train", "benign", "js-word", SLOTS["search"], "a?")]
    assert train_v1.shape_accuracy(items)["문장부호로 끝남"] == 1.0


def test_problem_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mixed = [*build_items(), attack("cmdi", "search", "zz; qq")]
    monkeypatch.setattr(train_v1, "OUT", tmp_path / "out")
    monkeypatch.setattr(train_v1, "build_items", lambda: mixed)
    with pytest.raises(SystemExit, match="세트를 만들지 않았다"):
        train_v1.main()
    assert not (tmp_path / "out").exists()
