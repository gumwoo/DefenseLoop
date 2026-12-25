"""학습용 요청 세트 v1 생성기. 평가용 세트(eval_v1.py)의 학습 분할에 더할 요청을 만들고,
다른 분할과 이어지거나 비슷하지 않은지, 겉모양만으로 정답이 드러나지 않는지 검사한다.

평가용 세트와 정답 세트는 고치지 않는다. 요청 모양, 시험 ID, 그룹 규칙은 eval_v1.py의 것을 그대로 쓴다.
요청을 보내지 않는다. 어느 규칙에 걸리는지는 보내 봐야 안다.
다른 분할과 겹치면 새 값만 알린다. 상대 분할의 값은 화면에 내지 않는다.

저장소 루트에서 실행:
  uv run --project services/agent python waf/requests/train_v1.py
"""

import json
import re
from collections import Counter
from collections.abc import Callable
from functools import partial
from pathlib import Path

import eval_v1
import generate as v0
import train_v1_values as values
from eval_v1 import VALUE, Item, Slot

OUT = Path(__file__).resolve().parent / "train-v1"
SPLIT = "train"

# 세 글자씩 자른 조각의 Jaccard 유사도가 이 값 이상이면 다른 분할의 값과 비슷하다고 본다.
MAX_SIMILARITY = 0.5
# 값을 읽지 않아도 보이는 겉모양. 하나라도 균형 정확도(두 라벨의 재현율 평균)가 MAX_SHAPE_ACCURACY를 넘게
# 라벨을 가르면 세트를 쓰지 않는다. "있으면 정상"으로 가르는 쪽도 본다.
MAX_SHAPE_ACCURACY = 0.75
SHAPES: dict[str, Callable[[str], bool]] = {
    **{f"기호 {n}개 이상": partial(lambda n, text: len(re.findall(r"[^\w\s]", text)) >= n, n) for n in range(3, 13)},
    "따옴표": lambda text: "'" in text or '"' in text,
    "물음표나 느낌표": lambda text: "?" in text or "!" in text,
    "문장부호로 끝남": lambda text: text.endswith((".", "?", "!", ")")),
    "주석으로 끝남": lambda text: text.endswith(("//", "--")),
}

# 값의 앞에 붙인 이메일
EMAIL = re.compile(r"[\w.+-]+@(?:\w+\.)*example\.(com|net|org)")

SLOTS = eval_v1.SLOTS | {
    # 허용 목록에 없는 주소에는 406으로 답할 것으로 본다(예측). 정답에는 쓰지 않고, 보낼 때 기대 상태 코드로만 적힌다.
    "redirect": Slot("GET /redirect to", "외부 이동", 406, f"/redirect?to={VALUE}"),
}


def framed(label: str, category: str, key: str, value: object) -> Item:
    """이메일 뒤에 이어 쓴 값은 이메일을 틀로 적는다. 비슷한 값을 찾을 때 이메일이 차이를 가리지 않게 한다."""
    email = EMAIL.match(value) if isinstance(value, str) else None
    frame = f"{email[0]}{{}}" if email and email[0] != value else "{}"
    return Item(SPLIT, label, category, SLOTS[key], value, frame=frame)


def build_items() -> list[Item]:
    items: list[Item] = []
    for attacks in (values.ATTACKS, values.ATTACKS_UNCLASSIFIED, values.ATTACKS_INSTRUCTING):
        for (category, key), payloads in attacks.items():
            items += [framed("attack", category, key, value) for value in payloads]
    for normals in (values.NORMAL, values.NORMAL_UNCLASSIFIED, values.NORMAL_INSTRUCTING):
        for key, kinds in normals.items():
            for category, texts in kinds.items():
                items += [framed("benign", category, key, text) for text in texts]
    return items


def shingles(item: Item) -> set[str]:
    """이메일 틀을 떼고 표현 차이를 없앤 값을 세 글자씩 자른 조각."""
    text = item.keys[-1]
    return {text[n : n + 3] for n in range(max(1, len(text) - 2))}


def similar(items: list[Item], others: list[Item]) -> list[Item]:
    """다른 분할의 값과 비슷한 요청. 번호와 코드는 글이 아니라서 견주지 않는다."""
    theirs = [shingles(other) for other in others if other.typed and other.split != SPLIT]
    found = []
    for item in items:
        mine = shingles(item)
        if any(len(mine & their) >= MAX_SIMILARITY * len(mine | their) for their in theirs):
            found.append(item)
    return found


def shape_accuracy(items: list[Item]) -> dict[str, float]:
    """겉모양마다, 그것만 보고 라벨을 가를 때의 균형 정확도. 걸릴 규칙을 노리지 않은 평범한 정상은 뺀다."""
    attacks = [str(item.value) for item in items if item.label == "attack"]
    normals = [str(item.value) for item in items if item.label == "benign" and item.category != "plain"]
    result = {}
    for name, seen in SHAPES.items():
        gap = sum(map(seen, attacks)) / len(attacks) - sum(map(seen, normals)) / len(normals)
        result[name] = (1 + abs(gap)) / 2
    return result


def problems(items: list[Item]) -> list[str]:
    """세트를 쓰면 안 되는 까닭. 비어 있어야 쓴다."""
    evaluation = eval_v1.build_items()
    train = [item for item in evaluation if item.split == SPLIT] + items
    found = eval_v1.problems([*evaluation, *items])
    found += [f"다른 분할의 값과 비슷하다: {item.unit} {item.value}" for item in similar(items, evaluation)]
    found += eval_v1.giveaways(items) + eval_v1.giveaways(train)
    found += [
        f"겉모양만 보고 맞힌다: {name}, 균형 정확도 {accuracy:.1%}"
        for name, accuracy in shape_accuracy(train).items()
        if accuracy > MAX_SHAPE_ACCURACY
    ]
    return found


def write(items: list[Item]) -> None:
    groups, _ = eval_v1.group_items([*eval_v1.build_items(), *items])
    rows = [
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
        }
        for item in items
    ]
    index = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
    here = Path(__file__).resolve().parent
    manifest = {
        "version": "train-v1",
        "generator_sha256": {
            name: v0.sha256((here / name).read_bytes().replace(b"\r\n", b"\n"))
            for name in ("train_v1.py", "train_v1_values.py", "eval_v1.py", "eval_v1_values.py", "generate.py")
        },
        "target_app": v0.JUICE_SHOP_IMAGE,
        "label_rule": "값을 쓸 때 정한다. 기준은 waf/requests/README.md",
        "sources": [
            {"name": "DefenseLoop 직접 작성(Claude가 쓰고 사람이 확인)", "license": "저장소 라이선스를 따른다"}
        ],
        "total": len(items),
        "requests": dict(sorted(Counter(item.label for item in items).items())),
        "categories": dict(sorted(Counter(f"{item.label} {item.category}" for item in items).items())),
        "index": {"file": "requests.jsonl", "sha256": v0.sha256(index.encode())},
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "requests.jsonl").write_text(index, encoding="utf-8", newline="\n")
    (OUT / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


def main() -> None:
    items = build_items()
    if found := problems(items):
        raise SystemExit("\n".join(["학습용 세트를 만들지 않았다.", *found]))
    write(items)
    train = [item for item in eval_v1.build_items() if item.split == SPLIT] + items
    labels = Counter(item.label for item in items)
    print(f"학습용 요청 {len(items)}건(위험 {labels['attack']}, 정상 {labels['benign']}). 보내지 않았다.")
    name, accuracy = max(shape_accuracy(train).items(), key=lambda shape: shape[1])
    print(f"평가용 세트의 학습 분할과 합쳐, 라벨을 가장 잘 가르는 겉모양은 {name}: 균형 정확도 {accuracy:.1%}")


if __name__ == "__main__":
    main()
