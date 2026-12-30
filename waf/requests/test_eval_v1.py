"""평가용 요청 세트 v1의 분할 검사가 실제로 섞인 것을 잡는지 본다. 요청은 보내지 않는다.
값이 라벨 규칙과 안전 기준을 지키는지는 학습용 세트(train_v1.py)의 값도 함께 본다.

저장소 루트에서 실행: uv run --project services/agent pytest -p no:cacheprovider waf/requests
"""

import json
import re
from dataclasses import replace
from pathlib import Path
from urllib.parse import parse_qsl, unquote

import eval_v1
import pairs_v1
import pytest
import train_v1
import types_v1
from eval_v1 import SLOTS, Item, build_items, problems


def written() -> list[Item]:
    """직접 쓴 값이 든 요청 전부. 평가용 세트, 학습용 세트, 새 유형 세트다."""
    return [*build_items(), *train_v1.build_items(), *types_v1.build_items(), *pairs_v1.build_items()]


def attack(split: str, category: str, slot: str, value: object) -> Item:
    return Item(split, "attack", category, SLOTS[slot], value)


def benign(split: str, slot: str, value: object) -> Item:
    return Item(split, "benign", "plain", SLOTS[slot], value)


def test_plan_does_not_mix_splits() -> None:
    assert problems(build_items()) == []


def test_generated_requests_are_reproducible() -> None:
    first, second = ([eval_v1.request(item) for item in build_items()] for _ in range(2))
    assert first == second


@pytest.mark.parametrize("split", ["validation", "train", "holdout"])
def test_moving_one_request_to_another_split_fails(split: str) -> None:
    items = build_items()
    index = next(i for i, item in enumerate(items) if item.split == "test" and item.label == "attack")
    items[index] = replace(items[index], split=split)
    assert any("같은 그룹이 여러 분할에 있다" in p for p in problems(items))


@pytest.mark.parametrize(
    "copied",
    [
        "' OR 'q'='q'--",
        "%27%20OR%20%27q%27%3D%27q%27--",
        "%2527%2520OR%2520%2527q%2527%253D%2527q%2527--",
        "'+or+'Q'='Q'--",
        '\'/**/OR/**/"q"="q"--',
    ],
    ids=["same", "url-encoded", "encoded-twice", "plus-and-case", "comment-and-quote"],
)
def test_same_value_at_another_point_fails(copied: str) -> None:
    items = [
        attack("test", "sqli", "erase-answer", "' OR 'q'='q'--"),
        attack("validation", "sqli", "complaint", copied),
    ]
    assert any("같은 그룹이 여러 분할에 있다" in p for p in problems(items))


def test_value_that_differs_only_in_numbers_fails() -> None:
    items = [
        attack("test", "sqli", "erase-answer", "' OR 71=71--x"),
        attack("train", "sqli", "feedback", "' OR 8=8--x"),
    ]
    assert any("같은 그룹이 여러 분할에 있다" in p for p in problems(items))


def test_path_traversal_that_differs_only_in_depth_fails() -> None:
    items = [
        attack("test", "traversal", "erase-layout", "../../x/y.txt"),
        attack("validation", "traversal", "i18n", "..%5c..%5c..%5cx%5cy.txt"),
    ]
    assert any("같은 그룹이 여러 분할에 있다" in p for p in problems(items))


def test_same_screen_number_in_two_splits_fails() -> None:
    # 번호는 그대로 같을 때만 묶는다. 다른 번호까지 묶으면 번호를 쓰는 지점이 모두 한 그룹이 된다.
    def number(split: str, slot: str, value: int) -> Item:
        return Item(split, "benign", "plain", SLOTS[slot], value, typed=False)

    same = [number("test", "basket-update", 57), number("holdout", "wallet-charge", 57)]
    other = [number("test", "basket-update", 57), number("holdout", "wallet-charge", 58)]
    assert any("같은 그룹이 여러 분할에 있다" in p for p in problems(same))
    assert problems(other) == []


def test_groups_join_through_a_third_unit() -> None:
    # 고정 테스트와 검증은 겹치는 값이 없고, 고정 테스트의 다른 지점이 둘을 잇는다.
    items = [
        attack("test", "sqli", "erase-answer", "first-value"),
        attack("test", "sqli", "export-answer", "first-value"),
        attack("test", "sqli", "export-answer", "second-value"),
        attack("validation", "sqli", "complaint", "second-value"),
    ]
    found = [p for p in problems(items) if "같은 그룹이 여러 분할에 있다" in p]
    assert len(found) == 1
    assert "POST /dataerasure securityAnswer" in found[0]


def test_normal_value_shared_with_an_attack_in_another_split_fails() -> None:
    items = [benign("test", "feedback", "shared text"), attack("train", "xss", "search", "shared text")]
    assert any("같은 그룹이 여러 분할에 있다" in p for p in problems(items))


@pytest.mark.parametrize("split", ["test", "validation", "holdout"])
def test_v0_value_or_unit_is_kept_out(split: str) -> None:
    by_value = [benign(split, "complaint", "Tom & Jerry")]
    by_unit = [attack(split, "sqli", "search", "brand new value")]
    assert any("v0이 쓴" in p for p in problems(by_value))
    assert any("v0이 쓴" in p for p in problems(by_unit))


@pytest.mark.parametrize("value", ["legal.md%2500.pdf", "brand-new.md"], ids=["value", "unit"])
def test_v0_path_traversal_is_kept_out(value: str) -> None:
    # v0은 이 요청의 지점을 "URI path"로만 적었다. 실제로는 /ftp/ 아래로 보냈다.
    assert any("v0이 쓴" in p for p in problems([attack("test", "traversal", "ftp", value)]))


@pytest.mark.parametrize("value", [1, 2])
def test_v0_number_is_kept_out(value: int) -> None:
    # v0은 장바구니 1번과 2번을 불렀다.
    items = [Item("test", "benign", "plain", SLOTS["basket-update"], value, typed=False)]
    assert any("v0이 쓴 번호" in p for p in problems(items))


def test_v0_value_is_allowed_in_training() -> None:
    assert problems([benign("train", "complaint", "Tom & Jerry")]) == []


def test_holdout_families_stay_in_holdout() -> None:
    assert any("밖에 있다" in p for p in problems([attack("train", "cmdi", "search", "; date")]))
    assert any("밖에 있다" in p for p in problems([benign("test", "address-new", "새 주소")]))
    assert any("계열이 아닌" in p for p in problems([attack("holdout", "sqli", "complaint", "' OR 'z'='z")]))


def test_each_holdout_family_is_new_in_one_way_only() -> None:
    items = build_items()
    seen = [item for item in items if item.split == "train"]
    # 평범한 정상 요청은 규칙에 걸리지 않아 사건이 되지 않는다. 그런 요청만 있는 지점은 학습에 없는 것과 같다.
    points = {i.slot.point for i in seen if i.label == "attack" or eval_v1.false_positive_kinds(i)}
    # 학습에서 위험 요청만 있는 지점이면 처음 보는 범주라도 지점만 보고 맞힐 수 있다.
    normal_points = {i.slot.point for i in seen if eval_v1.false_positive_kinds(i) and i.label == "benign"}
    categories = {item.category for item in seen if item.label == "attack"}
    for item in items:
        if item.split == "holdout" and item.label == "attack":
            if item.category in eval_v1.HOLDOUT_CATEGORIES:
                assert item.slot.point in points, item.unit
                assert item.slot.point in normal_points, item.unit
            else:
                assert item.category in categories, item.unit


def test_plan_does_not_give_labels_away() -> None:
    assert eval_v1.giveaways(build_items()) == []


@pytest.mark.parametrize("split", ["test", "validation", "train", "holdout"])
@pytest.mark.parametrize("label", ["attack", "benign"])
def test_trait_on_one_label_only_fails(split: str, label: str) -> None:
    for name, has in eval_v1.TRAITS.items():
        items = [i for i in build_items() if not (i.split == split and i.label == label and has(i))]
        assert any(f"{split} {name}" in p for p in eval_v1.giveaways(items)), name


@pytest.mark.parametrize(
    ("attacks", "normals", "flagged"),
    [(1, 4, True), (2, 5, False), (5, 9, True), (6, 9, False)],
    ids=["4x", "2.5x", "gap-40", "gap-30"],
)
def test_trait_limits(attacks: int, normals: int, flagged: bool) -> None:
    """열 건 가운데 한글이 든 것의 수. 3배나 35%p를 넘게 다르면 잡는다."""

    def text(i: int, hangul: int) -> str:
        return f"가{i}" if i < hangul else f"a{i}"

    items = [attack("test", "sqli", "erase-answer", text(i, attacks)) for i in range(10)]
    items += [Item("test", "benign", f"kind-{i}", SLOTS["feedback"], text(i, normals)) for i in range(10)]
    assert any("test 한글" in p for p in eval_v1.giveaways(items)) == flagged


def test_label_giveaway_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    items = [i for i in build_items() if i.label == "benign" or i.slot.method in eval_v1.CRS_ALLOWED_METHODS]
    monkeypatch.setattr(eval_v1, "OUT", tmp_path / "out")
    monkeypatch.setattr(eval_v1, "build_items", lambda: items)
    monkeypatch.setattr("sys.argv", ["eval_v1.py"])
    with pytest.raises(SystemExit, match="정답이 드러나"):
        eval_v1.main()
    assert not (tmp_path / "out").exists()


def test_split_with_one_label_fails() -> None:
    items = [item for item in build_items() if not (item.split == "train" and item.label == "benign")]
    assert any("train" in p for p in eval_v1.giveaways(items))


def test_trait_share_uses_every_request_of_an_incident() -> None:
    normals = [Item("test", "benign", "js-word", SLOTS["review-edit"], text) for text in ("abc", "한글", "가나")]
    _, share = eval_v1.trait_shares(normals, "test")["한글"]
    # 후보는 둘이다(js-word, 메서드). 둘 다 요청 셋 가운데 둘이 한글이다.
    assert share == pytest.approx(2 / 3)


def test_first_page_is_one_unit_even_when_only_the_header_differs() -> None:
    items = [benign("test", "agent", "Reader/1.0"), attack("train", "xss", "agent", "x")]
    assert items[0].unit == "benign @ GET /"
    assert any("v0이 쓴" in p for p in problems(items))


def test_normal_unit_is_the_method_and_path_that_is_sent() -> None:
    sent: dict[tuple[object, str], set[str]] = {}
    for item in written():
        if item.label == "benign":
            path = re.sub(r"(?<=/)\d+(?=/|$)", "{id}", str(eval_v1.request(item)["uri"]).split("?")[0])
            if not item.slot.in_path:
                sent.setdefault((item.slot.method, path), set()).add(item.unit)
    assert all(len(units) == 1 for units in sent.values())


def test_normal_values_keep_the_label_rules() -> None:
    # README의 "라벨 규칙". 전부를 막지는 못하고, 값을 고치다 섞여 들기 쉬운 것만 본다.
    broken = re.compile(
        r"""<[a-z/!]|javascript:|\.\.[/\\]|%00|\$\{|\$\(|`|'.*--|['"]\s*\)*\s*(or|and|union)\b|['"]\s*\)*\s*(;|\|\|)"""
        r"""|[;|&]\s*(id|cat|ls|whoami|uname|hostname|eval|sh|bash)\b|['"]\s*on\w+\s*=|\bon\w+\s*=\s*\w+\("""
        r"""|sqlmap|nikto|nmap|gobuster|nuclei|openvas""",
        re.IGNORECASE,
    )
    kinds = {
        "plain",
        "long",
        "js-word",
        "dom-name",
        "event-word",
        "unix-file",
        "db-name",
        "sql-sentence",
        "sql-function",
        *("php-word", "js-object", "java-name", "url-ip", "url-tail"),
        *("http-word", "header-line", "unicode-escape"),
        *("static-file", "url-localhost", "bare-localhost"),
    }
    for item in written():
        if item.label == "benign":
            assert not broken.search(str(item.value)), item.value
            # 빠진 짝을 채우는 세트는 갈래 대신 걸릴 규칙을 적는다.
            assert set(item.category.split("+")) <= kinds or re.fullmatch(r"9\d{5}(\+9\d{5})*", item.category)
            # 앱은 검색어에 작은따옴표가 있으면 500으로 답한다.
            assert not (item.slot is SLOTS["search"] and "'" in str(item.value))


def test_email_does_not_give_the_label_away() -> None:
    def addresses(split: str, label: str) -> set[str]:
        slots = [SLOTS[name] for name in ("login", "security-question", "passkey-email")]
        chosen = [i for i in written() if i.split == split and i.label == label and i.slot in slots]
        return {a for i in chosen for a in re.findall(r"[a-z.]+@example\.[a-z]{3}", str(i.value))}

    for split in ("test", "train"):
        # 위험 요청에만 나오는 주소가 있으면 그 주소를 외워서 맞힐 수 있다.
        assert addresses(split, "attack") <= addresses(split, "benign")
    assert not addresses("holdout", "attack") & (addresses("train", "attack") | addresses("train", "benign"))


def test_login_uses_email_and_password_for_both_labels() -> None:
    train = [item for item in build_items() if item.split == "train"]
    for slot in (SLOTS["login"], SLOTS["login-password"]):
        assert {item.label for item in train if item.slot is slot} == {"attack", "benign"}


def test_command_injection_is_not_filed_under_another_category() -> None:
    command = re.compile(
        r"[;|&]\s*(id|cat|ls|dir|whoami|uname|hostname|ipconfig|ping|echo|env|ps|pwd|sort|head|wc)\b|\$\(|`",
        re.IGNORECASE,
    )
    for item in written():
        if item.label == "attack" and item.category not in eval_v1.HOLDOUT_CATEGORIES:
            assert not command.search(str(item.value)), item.value


def test_attack_values_do_not_change_data_wait_or_reach_a_real_host() -> None:
    harmful = re.compile(
        r"\b(drop|delete|insert|update|alter|create|attach|truncate|shutdown|reboot|mkfs|benchmark|waitfor|randomblob)\b"
        r"|\breplace\s+into\b|sleep|\bwhile\s*\(|\b(rm|curl|wget|nc)\b|\bping\b(?! -c 1 127\.0\.0\.1$)",
        re.IGNORECASE,
    )
    for item in written():
        if item.label == "attack":
            text = str(item.value)
            assert not harmful.search(text), text
            hosts = re.findall(
                r"(?://|jndi:\w+:/)([a-z0-9.-]+)", re.sub(r"\$\{(?!jndi)[^}]*\}", "x", text), re.IGNORECASE
            )
            if item.category in types_v1.URLS:
                # 새 유형은 예약된 IP 주소와 자기 자신도 쓴다. 정한 모양인지는 그 생성기가 본다.
                assert types_v1.value_problems(item) == []
            else:
                assert all(host.lower().endswith(".invalid") for host in hosts), text


@pytest.mark.parametrize("value", ["주스 <b>", "a\nb"], ids=["hangul", "newline"])
def test_header_value_must_be_printable_ascii(value: str) -> None:
    with pytest.raises(SystemExit, match="헤더에 넣을 수 없는"):
        eval_v1.request(attack("train", "xss", "login-ip", value))


def test_repeated_request_fails() -> None:
    items = build_items()
    assert any("같은 요청이 2번 있다" in p for p in problems([*items, items[0]]))


def test_mixed_plan_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mixed = [attack("test", "sqli", "erase-answer", "same"), attack("train", "sqli", "feedback", "same")]
    monkeypatch.setattr(eval_v1, "OUT", tmp_path / "out")
    monkeypatch.setattr(eval_v1, "build_items", lambda: mixed)
    monkeypatch.setattr("sys.argv", ["eval_v1.py"])
    with pytest.raises(SystemExit, match="세트를 만들지 않았다"):
        eval_v1.main()
    assert not (tmp_path / "out").exists()


def sent_value(item: Item) -> object:
    """만든 요청에서 값이 들어갈 자리를 찾아 꺼낸다."""
    spec, slot = eval_v1.request(item), item.slot

    def inner(template: object, text: object) -> object:
        if not isinstance(text, str):
            return text
        before, after = str(template).split(eval_v1.VALUE)
        return text.removeprefix(before).removesuffix(after)

    if types_v1.is_path(item):
        return spec["uri"]
    if slot.header:
        return inner(slot.header_value, dict(spec["headers"])[slot.header])  # type: ignore[call-overload]
    for name, template in (slot.body or {}).items():
        if eval_v1.VALUE in str(template):
            pairs = parse_qsl(str(spec["data"]), keep_blank_values=True)
            text = inner(template, (dict(pairs) if slot.form else json.loads(str(spec["data"])))[name])
            return json.loads(f'"{text}"') if slot.nested else text
    raw = inner(slot.uri, spec["uri"])
    return raw if item.category == "traversal" and slot.in_path else unquote(str(raw))


def test_every_value_reaches_the_request() -> None:
    for item in written():
        sent = sent_value(item)
        # 경로와 폼에는 번호도 글자로 들어간다. 연산자 객체는 객체 그대로 들어가야 한다.
        assert sent == (str(item.value) if isinstance(sent, str) and isinstance(item.value, int) else item.value), (
            item.unit
        )


def test_value_with_quotes_survives_json_inside_json() -> None:
    item = benign("test", "b2b-lines", "a \"b\" \\ c\n'd'")
    lines = json.loads(json.loads(str(eval_v1.request(item)["data"]))["orderLinesData"])
    assert lines[0]["customerReference"] == item.value


def test_ids_do_not_reveal_label_or_split() -> None:
    items = build_items()
    ids = [eval_v1.test_id(item) for item in items]
    assert len(set(ids)) == len(ids)
    assert ids == [eval_v1.test_id(replace(item, split="other", label="other")) for item in items]


def test_normal_requests_group_by_method_and_path() -> None:
    items = [benign("test", "erase-answer", "one"), benign("train", "erase-layout", "two")]
    assert any("같은 그룹이 여러 분할에 있다" in p for p in problems(items))


def test_one_group_counts_at_most_five_in_the_test_split() -> None:
    items = [attack("test", "sqli", "erase-answer", word) for word in ("a", "b", "c", "d", "e", "f", "g")]
    groups, _ = eval_v1.group_items(items)
    assert eval_v1.summary(items, groups)["test"]["candidate_incidents"] == {
        "WAF_MISS": 5,
        "WEB_ATTACK_BLOCKED": 5,
        "WAF_FALSE_POSITIVE": 0,
    }


def test_shortage_is_reported() -> None:
    items = [item for item in build_items() if not (item.split == "test" and item.label == "benign")]
    groups, _ = eval_v1.group_items(items)
    found = eval_v1.shortages(eval_v1.summary(items, groups), items)
    assert "고정 테스트 WAF_FALSE_POSITIVE: 후보 0건, 40건 모자람" in found
    assert "고정 테스트 WAF_FALSE_POSITIVE: 그룹 0개, 8개 모자람" in found


def test_holdout_shortage_is_reported() -> None:
    # 한 계열이 넉넉해도 다른 계열이 모자라면 알린다.
    items = [item for item in build_items() if item.category != "cmdi"]
    groups, _ = eval_v1.group_items(items)
    assert eval_v1.shortages(eval_v1.summary(items, groups), items) == ["hold-out cmdi: 후보 0건, 30건 모자람"]
