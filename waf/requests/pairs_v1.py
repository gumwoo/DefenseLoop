"""학습 데이터에 빠진 짝을 채울 요청 세트 v1 생성기. 학습과 검증에 쓸 요청을 만들고,
분할이 섞이거나 정상이 한 사건으로 묶이지 않는지, 겉모양만으로 정답이 드러나지 않는지 검사한다.

이미 고정한 세트의 기록에 eval_v1.py, train_v1.py, types_v1.py의 해시가 있어 고치지 않고 따로 둔다.
요청 모양, 시험 ID, 그룹 규칙은 eval_v1.py의 것을 그대로 쓴다. 요청을 보내지 않는다.

저장소 루트에서 실행:
  uv run --project services/agent python waf/requests/pairs_v1.py
"""

import json
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path

import eval_v1
import generate as v0
import pairs_v1_values as values
import train_v1
import types_v1
from eval_v1 import Item

OUT = Path(__file__).resolve().parent / "pairs-v1"
SPLITS = ("train", "validation")
# 정답이 이유 4번이 되어 학습에 쓸 수 없는 묶음(라벨 기준서 6절). 정상만 넣으면 한쪽만 배운다.
ONE_SIDED = {"942100", "930120"}
# 이 세트를 만들며 찾은 겉모양. train_v1.SHAPES는 고정한 세트의 해시에 들어 있어 고치지 않고 여기에 더한다.
MORE_SHAPES: dict[str, Callable[[str], bool]] = {
    "따옴표나 주석으로 끝남": lambda text: bool(re.search(r"(['\"]|--|//)\s*$", text)),
    "영어 축약형": lambda text: bool(re.search(r"[A-Za-z]'[a-z]", text)),
}


def rows() -> list[tuple[Item, str]]:
    """요청과 걸릴 규칙. 정상의 갈래(category)는 걸릴 규칙이다."""
    found = [
        (Item(split, "attack", category, train_v1.SLOTS[key], text), rules)
        for split, attacks in values.ATTACKS.items()
        for (category, key), kinds in attacks.items()
        for rules, texts in kinds.items()
        for text in texts
    ]
    return found + [
        (Item(split, "benign", rules, train_v1.SLOTS[key], text), rules)
        for split, normals in values.NORMAL.items()
        for key, kinds in normals.items()
        for rules, text in kinds.items()
    ]


def build_items() -> list[Item]:
    return [item for item, _ in rows()]


def predicted() -> dict[str, list[str]]:
    """시험 ID마다 걸릴 규칙. PUT이면 걸리는 911100은 적지 않는다."""
    return {eval_v1.test_id(item): sorted(rules.split("+")) for item, rules in rows()}


def shape_accuracy(items: list[Item]) -> dict[str, float]:
    """train_v1.shape_accuracy와 같은 셈을 앞의 겉모양과 MORE_SHAPES에 한다."""
    attacks = [str(item.value) for item in items if item.label == "attack"]
    normals = [str(item.value) for item in items if item.label == "benign" and item.category != "plain"]
    found = train_v1.shape_accuracy(items)
    for name, seen in MORE_SHAPES.items():
        gap = sum(map(seen, attacks)) / len(attacks) - sum(map(seen, normals)) / len(normals)
        found[name] = (1 + abs(gap)) / 2
    return found


def problems(items: list[Item]) -> list[str]:
    """세트를 쓰면 안 되는 이유. 비어 있어야 쓴다."""
    before = [*eval_v1.build_items(), *train_v1.build_items(), *types_v1.build_items()]
    train = [item for item in [*before, *items] if item.split == "train"]
    found = [f"학습과 검증 밖의 분할이다: {item.unit}" for item in items if item.split not in SPLITS]
    found += [
        f"학습에 짝을 둘 수 없는 규칙에만 걸리는 정상이다: {item.unit} {item.value}"
        for item in items
        if item.label == "benign" and item.category in ONE_SIDED
    ]
    # 관측에서 메서드·경로와 걸린 규칙이 같은 정상은 한 사건으로 묶여, 뒤의 값은 레코드가 되지 않는다.
    # 차단에서는 처음 막은 규칙까지만 로그에 남아 더 묶일 수 있다. 그것은 보내 봐야 안다.
    normals = Counter(
        (item.unit, "+".join(sorted(item.category.split("+")))) for item in items if item.label == "benign"
    )
    found += [f"한 사건으로 묶일 정상이 {n}건이다: {unit} {rules}" for (unit, rules), n in normals.items() if n > 1]
    found += eval_v1.problems([*before, *items])
    found += [
        f"다른 분할의 값과 비슷하다: {item.unit} {item.value}" for item in types_v1.similar(items, [*before, *items])
    ]
    found += eval_v1.giveaways(items) + eval_v1.giveaways(train)
    # 학습은 앞의 세트와 합쳐서, 검증은 이 세트만 본다.
    validation = [item for item in items if item.split == "validation"]
    found += [
        f"겉모양만 보고 맞힌다: {split} {name}, 균형 정확도 {accuracy:.1%}"
        for split, chosen in (("학습", train), ("검증", validation))
        if {item.label for item in chosen} == {"attack", "benign"}
        for name, accuracy in shape_accuracy(chosen).items()
        if accuracy > train_v1.MAX_SHAPE_ACCURACY
    ]
    return found


def write(items: list[Item]) -> None:
    before = [*eval_v1.build_items(), *train_v1.build_items(), *types_v1.build_items()]
    groups, _ = eval_v1.group_items([*before, *items])
    index = "".join(
        json.dumps(
            {
                "testId": eval_v1.test_id(item),
                "split": item.split,
                "label": item.label,
                "category": item.category,
                "point": item.slot.point,
                "area": item.slot.area,
                "value": item.value,
                "unit": item.unit,
                "group": groups.find(item.unit),
            },
            ensure_ascii=False,
        )
        + "\n"
        for item in items
    )
    here = Path(__file__).resolve().parent
    names = [f"{name}{part}.py" for name in ("pairs_v1", "types_v1", "train_v1", "eval_v1") for part in ("", "_values")]
    manifest = {
        "version": "pairs-v1",
        "generator_sha256": {
            name: v0.sha256((here / name).read_bytes().replace(b"\r\n", b"\n")) for name in [*names, "generate.py"]
        },
        "target_app": v0.JUICE_SHOP_IMAGE,
        "label_rule": "값을 쓸 때 정한다. 기준은 eval/label-guide.md 2-1절(v2)",
        "total": len(items),
        "requests": dict(sorted(Counter(f"{item.split} {item.label}" for item in items).items())),
        "index": {"file": "requests.jsonl", "sha256": v0.sha256(index.encode())},
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "requests.jsonl").write_text(index, encoding="utf-8", newline="\n")
    text = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    (OUT / "manifest.json").write_text(text, encoding="utf-8", newline="\n")


def main() -> None:
    items = build_items()
    if found := problems(items):
        raise SystemExit("\n".join(["세트를 만들지 않았다.", *found]))
    write(items)
    counts = Counter(f"{item.split} {item.label}" for item in items)
    print(f"빠진 짝을 채울 요청 {len(items)}건({dict(sorted(counts.items()))}). 보내지 않았다.")


if __name__ == "__main__":
    main()
