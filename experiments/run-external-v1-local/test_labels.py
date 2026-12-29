"""라벨을 확인할 화면에 요청이 빠짐없이, 글자로만 들어가는지 본다. 값은 여기서 지어낸 것이다."""

import base64
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import labels
import pytest
import run
from test_run import record, request

BREAKING = "</script><img src=x onerror=alert(1)>"


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    """just external-send가 남긴 것과 같은 결과 폴더"""
    form = {"method": "POST", "content_type": "application/x-www-form-urlencoded"}
    rows = [
        ("sqli", "sqli", request("a.yaml#1", "/a%2Fb?q=1%2527 or 1&empty=")),
        ("sqli", "sqli", request("a.yaml#2", "/post", body="q=x+y", **form)),
        ("unseen", "php", request("b.yaml#1", f"/?q={BREAKING}")),
        ("benign", "942", request("site.json#1", "/?q=select a gift", source="wcp", label="benign")),
    ]
    seen: dict[str, int] = {}
    ordered = []
    for bucket, kind, req in rows:
        seen[bucket] = seen.get(bucket, 0) + 1
        ordered.append({"bucket": bucket, "kind": kind, "order": seen[bucket], "request": req})
    observe = {req.id: [record(req, ["942100", "942999"])] for _, _, req in rows}
    block = {req.id: [record(req, ["942100"])] for _, _, req in rows}
    run.write_results(tmp_path, ordered, {"observe": observe, "block": block})
    return tmp_path


def test_every_kind_has_a_question_and_every_bucket_a_title() -> None:
    kinds = {kind for name, (_, found) in run.BUCKETS.items() if name != "benign" for kind in found}
    assert set(labels.KINDS) == kinds | {"benign"}
    assert list(labels.BUCKETS) == list(run.BUCKETS)


def test_candidates_are_shown_in_the_order_they_are_read(folder: Path) -> None:
    data = labels.sheet(folder)
    items = {bucket["name"]: bucket["items"] for bucket in data["buckets"]}
    assert [item["from"] for item in items["sqli"]] == ["crs-tests · a.yaml#1", "crs-tests · a.yaml#2"]
    assert [item["kind"] for item in (*items["unseen"], *items["benign"])] == ["php", "benign"]
    assert {bucket["name"]: bucket["target"] for bucket in data["buckets"]}["benign"] == 120
    assert data["run"] == hashlib.sha256((folder / "candidates.jsonl").read_bytes()).hexdigest()

    first, second = items["sqli"]
    assert first["fields"] == [["경로", "", "/a/b"], ["쿼리", "q", "1%27 or 1"], ["쿼리", "empty", ""]]
    assert second["fields"][0] == ["경로", "", "/post"] and second["fields"][2:] == [["본문", "q", "x y"]]
    # 모델에 더 적게 보이는 차단 로그의 것만 보여 준다.
    assert first["hits"] == [
        {"rule": "942100", "message": "m", "part": "x", "where": "ARGS:q", "value": "1%27 or 1"}
    ]  # fmt: skip
    assert first["raw"] == "GET /a%2Fb?q=1%2527 or 1&empty=\n"


@pytest.mark.parametrize(
    ("body", "content_type", "expected"),
    [
        ('{"a":{"b":[1,"x"]},"c":[]}', "application/json", [["a.b[0]", "1"], ["a.b[1]", "x"], ["c", "[]"]]),
        ('[{"a":null}]', "text/plain", [["[0].a", "null"]]),
        ('{"a": broken', "application/json", [["", '{"a": broken']]),
        ("[" * 100_000, "application/json", [["", "[" * 100_000]]),
        ("<a b='c&d=e'/>", "text/xml", [["", "<a b='c&d=e'/>"]]),
        ("a=1&a=2&b", "application/x-www-form-urlencoded; charset=x", [["a", "1"], ["a", "2"], ["b", ""]]),
        ('{"q":"first","q":"second"}', "application/json", [["", '{"q":"first","q":"second"}']]),
        ('{"a":{"b":1,"b":2}}', "application/json", [["", '{"a":{"b":1,"b":2}}']]),
        ("<a b='c&d=e'/>", "application/x-www-form-urlencoded", [["", "<a b='c&d=e'/>"]]),
        ("no+name&here", "application/x-www-form-urlencoded", [["", "no name&here"]]),
    ],
)
def test_a_body_is_split_only_when_nothing_is_lost(body: str, content_type: str, expected: list[list[str]]) -> None:
    fields = labels.fields_of({"uri": "/", "body": body, "contentType": content_type})
    assert fields[1:] == [["헤더", "Content-Type", content_type], *(["본문", *pair] for pair in expected)]


def test_a_query_without_a_name_is_shown_as_a_value() -> None:
    fields = labels.fields_of({"uri": "/?two%20%20words", "body": "", "contentType": ""})
    assert fields[1:] == [["쿼리", "", "two  words"]]


def test_characters_that_hide_or_reverse_text_are_spelled_out() -> None:
    assert labels.visible("a\x00b\u202ec\u200bd\udcff\n\t한") == "a\\x00b\\u202ec\\u200bd\\xff\n\t한"
    assert labels.visible("\xad\u3164\U000e0041") == "\\xad\\u3164\\U000e0041"
    fields = labels.fields_of({"uri": "/%00%ff?q=%E2%80%AE", "body": "", "contentType": ""})
    assert fields == [["경로", "", "/\\x00\\xff"], ["쿼리", "q", "\\u202e"]]


def test_every_rule_that_hit_is_shown_even_without_a_place_or_data() -> None:
    line = json.loads(record(request("a"), []))
    texts = ['[id "942190"]', '[id "941100"] [data "Matched Data: first"]', '[id "941100"] [data "Matched Data: next"]']
    line["messages"] = [{"error_message": f"Coraza: Warning. {text}"} for text in texts]
    line["messages"].append({"error_message": 'Coraza: Warning. [id "980170"] [data "score"]'})
    hits = [(hit["rule"], hit["part"], hit["where"], hit["value"]) for hit in labels.hits_of(json.dumps(line))]
    assert hits == [("942190", "", "", ""), ("941100", "", "", "first"), ("941100", "", "", "next")]


def test_names_the_guide_leaves_out_are_told_to_the_reader() -> None:
    guide = (run.ROOT / "eval" / "label-guide.md").read_text(encoding="utf-8")
    left_out = next(line for line in guide.splitlines() if line.strip().startswith("- 숨김 폴더 밖의"))
    names = re.findall(r"`([^`]+)`", left_out)
    assert "auth.json" in names
    assert all(name in labels.KINDS[kind][2] for name in names for kind in ("file", "benign"))


@pytest.fixture
def judged(tmp_path: Path) -> tuple[Path, Path, Path]:
    """후보 60건에 답이 둘 있는 결과. sqli는 1~5번이 갈리고 6~45번이 둘 다 맞음, 정상은 한 번만 판정했다."""
    out = tmp_path / "out"
    out.mkdir()
    rows = [("sqli", "sqli", request(f"a.yaml#{n}", f"/?q=v{n}")) for n in range(1, 51)]
    rows += [("unseen", kind, request(f"{kind}.yaml", f"/?q={kind}")) for kind in ("ssti", "php", "nodejs")]
    rows += [("benign", "942", request(f"b.json#{n}", f"/?q=b{n}", source="wcp", label="benign")) for n in range(7)]
    seen: dict[str, int] = {}
    ordered = []
    for bucket, kind, req in rows:
        seen[bucket] = seen.get(bucket, 0) + 1
        ordered.append({"bucket": bucket, "kind": kind, "order": seen[bucket], "request": req})
    logs = {req.id: [record(req, ["942100"])] for _, _, req in rows}
    run.write_results(out, ordered, {"observe": logs, "block": logs})
    same = {"run": hashlib.sha256((out / "candidates.jsonl").read_bytes()).hexdigest(), "guide": labels.GUIDE}
    same["asked"] = "0" * 64  # 지금 문구가 아니다. 문구를 고친 뒤에 옛 문구로 갈린 것을 다시 볼 수 있어야 한다.
    first = {**dict.fromkeys(labels.BUCKETS, ""), "sqli": "yyyaa" + "y" * 40 + "an", "unseen": "yya", "benign": "ypy"}
    second = {**first, "sqli": "anpyy" + "y" * 40 + "na", "unseen": "aay"}
    del second["benign"]
    for name, answers in (("first", first), ("second", second)):
        (tmp_path / f"{name}.json").write_text(json.dumps({**same, "answers": answers}), encoding="utf-8")
    return out, tmp_path / "first.json", tmp_path / "second.json"


def test_a_review_holds_every_disputed_candidate_and_a_sample(judged: tuple[Path, Path, Path]) -> None:
    data, written = labels.review(*judged)
    listed = json.loads(written)
    why = {(row["bucket"], row["order"]): row["why"] for row in listed["rows"]}
    assert {key for key, value in why.items() if value == "disputed"} == {
        *(("sqli", n) for n in range(1, 6)),
        *(("unseen", n) for n in range(1, 4)),
    }
    sample = [order for (bucket, order), value in why.items() if value == "sample"]
    assert len(sample) == labels.SAMPLED and all(6 <= order <= 45 for order in sample) and listed["agreed"] == 40
    assert data["run"] == hashlib.sha256(written.encode()).hexdigest()

    # 화면의 순서가 목록의 순서다. 유형끼리 모은다.
    whole = {bucket["name"]: bucket["items"] for bucket in labels.sheet(judged[0])["buckets"]}
    shown = [item for bucket in data["buckets"] for item in bucket["items"]]
    assert shown == [whole[row["bucket"]][row["order"] - 1] for row in listed["rows"]]
    assert [item["kind"] for item in shown] == ["sqli"] * 25 + ["php", "nodejs", "ssti"]
    assert [bucket["target"] for bucket in data["buckets"]] == [None, None]


def test_a_review_does_not_tell_which_candidates_were_disputed(judged: tuple[Path, Path, Path]) -> None:
    out, first, second = judged
    data, written = labels.review(out, first, second)
    assert {key for bucket in data["buckets"] for item in bucket["items"] for key in item} == {
        "kind", "from", "method", "fields", "hits", "raw",
    }  # fmt: skip
    assert {*data} == {"run", "guide", "asked", "kinds", "buckets"}
    assert {key for bucket in data["buckets"] for key in bucket} == {"name", "title", "target", "items"}
    # 두 답을 서로 바꿔도 화면은 같다.
    assert labels.review(out, second, first)[0]["buckets"] == data["buckets"]
    # 표본이 앞이나 뒤에 몰리지 않는다.
    why = [row["why"] for row in json.loads(written)["rows"] if row["bucket"] == "sqli"]
    assert "disputed" in why[:12] and "disputed" in why[12:]


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"run": "0"}, "다른 후보"),
        ({"guide": "v9"}, "다른 후보"),
        ({"asked": "1" * 64}, "기준 문구가 서로 다르다"),
        ({"answers": {"sqli": "y"}}, "건수가 다르다"),
    ],
)
def test_a_review_is_not_made_from_answers_that_do_not_match(
    judged: tuple[Path, Path, Path], change: dict[str, Any], message: str
) -> None:
    second = judged[2]
    second.write_text(json.dumps({**json.loads(second.read_text(encoding="utf-8")), **change}), encoding="utf-8")
    with pytest.raises(SystemExit, match=message):
        labels.review(*judged)


def without_asked(path: Path) -> None:
    found = json.loads(path.read_text(encoding="utf-8"))
    del found["asked"]
    path.write_text(json.dumps(found), encoding="utf-8")


def test_answers_that_do_not_say_the_wording_are_taken_only_when_told(
    judged: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    out, first, second = judged
    told = ["labels.py", str(out), "--judged", str(first), str(second), "--allow-missing-asked"]
    # 한쪽에만 없으면 같은 문구인지 알 수 없으므로 허용해도 받지 않는다.
    without_asked(second)
    monkeypatch.setattr(sys, "argv", told)
    with pytest.raises(SystemExit, match="기준 문구가 서로 다르다"):
        labels.main()
    without_asked(first)
    monkeypatch.setattr(sys, "argv", told[:-1])
    with pytest.raises(SystemExit, match="기준 문구의 해시가 없는"):
        labels.main()
    assert not (first.parent / "review.json").exists()
    monkeypatch.setattr(sys, "argv", told)
    labels.main()
    assert (first.parent / "review.json").exists()


def test_a_review_is_written_next_to_the_first_answers(
    judged: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    out, first, second = judged
    monkeypatch.setattr(sys, "argv", ["labels.py", str(out), "--judged", str(first), str(second)])
    labels.main()
    assert [path.name for path in (first.parent / "review").iterdir()] == ["review.html"]
    held = (first.parent / "review" / "review.html").read_text(encoding="utf-8")
    assert "disputed" not in held and "testId" not in held and not (out / "labels.html").exists()
    listed = (first.parent / "review.json").read_bytes()
    assert hashlib.sha256(listed).hexdigest() in held

    # 같은 목록이면 다시 만들고, 문구가 바뀌면 답을 되돌릴 목록을 덮어쓰지 않는다.
    labels.main()
    monkeypatch.setitem(labels.KINDS, "php", ("다른", "문구", "로", "묻는다"))
    with pytest.raises(SystemExit, match="이미 있다"):
        labels.main()
    assert (first.parent / "review.json").read_bytes() == listed


def test_answers_to_other_wording_are_told_apart(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    before = labels.sheet(folder)
    monkeypatch.setitem(labels.KINDS, "php", ("다른", "문구", "로", "묻는다"))
    after = labels.sheet(folder)
    assert before["run"] == after["run"] and before["asked"] != after["asked"]


@pytest.mark.parametrize("change", [{"order": 7}, {"requestSha256": "0" * 64}])
def test_a_sheet_is_not_made_from_results_that_do_not_match(folder: Path, change: dict[str, Any]) -> None:
    path = folder / "candidates.jsonl"
    first, *rest = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join([json.dumps({**json.loads(first), **change}), *rest]), encoding="utf-8")
    with pytest.raises(SystemExit, match="맞지 않는다"):
        labels.sheet(folder)


def test_the_page_holds_values_only_as_data(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["labels.py", str(folder)])
    labels.main()
    page = (folder / "labels.html").read_text(encoding="utf-8")

    assert BREAKING not in page and page.count("</script>") == 2
    held = page.split('id="data">')[1].split("</script>")[0]
    assert json.loads(held) == json.loads(json.dumps(labels.sheet(folder)))
    script = page.split("<script>")[1].split("</script>")[0]
    allowed = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{allowed}'" in page


def test_a_folder_inside_a_repository_is_refused(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (folder / ".git").mkdir()
    monkeypatch.setattr(sys, "argv", ["labels.py", str(folder)])
    with pytest.raises(SystemExit, match="저장소 밖"):
        labels.main()
    assert not (folder / "labels.html").exists()
