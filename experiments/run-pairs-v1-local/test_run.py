"""빠진 짝을 채울 요청을 보내는 스크립트가 보낼 것과 쓰지 않을 것을 맞게 고르는지 본다. 요청은 보내지 않는다.

저장소 루트에서 실행: uv run --project services/agent pytest -p no:cacheprovider experiments/run-pairs-v1-local
"""

import json
from pathlib import Path
from typing import Any

import pytest
import run


def record(test_id: str, rules: list[str], text: str = "", denied: bool = False) -> str:
    """Coraza 감사 로그 한 줄. 읽는 칸만 넣는다."""
    word = "Access denied" if denied else "Warning"
    messages = [
        {"error_message": f'[client "127.0.0.1"] Coraza: {word} (phase 2). [id "{rule}"] [data "{text}"]'}
        for rule in rules
    ]
    request = {"method": "POST", "uri": "/api/Complaints", "headers": {"x-defenseloop-test-id": [test_id]}}
    transaction = {
        "request": request,
        "is_interrupted": denied,
        "unix_timestamp": 1_767_225_600_000_000_000,
        "client_ip": "127.0.0.1",
    }
    return json.dumps({"transaction": transaction, "messages": messages})


def write(out: Path, extra: dict[str, list[str]], drop: str = "") -> None:
    """적어 둔 대로 걸린 관측 기록에 규칙을 더하거나 한 건을 뺀다."""
    predicted = run.pairs_v1.predicted()
    for name in run.SPLIT_OF:
        ids = [run.eval_v1.test_id(item) for item in run.items(name)]
        lines = [record(id_, [*predicted[id_], "911100", *extra.get(id_, [])]) for id_ in ids if id_ != drop]
        folder = out / "observe" / name
        folder.mkdir(parents=True)
        (folder / "audit.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")


def first(name: str) -> str:
    test_id: str = run.eval_v1.test_id(run.items(name)[0])
    return test_id


def test_every_request_is_sent_once_and_only_from_open_splits() -> None:
    splits = {name: {item.split for item in run.items(name)} for name in run.SETS}
    # 세트를 더하면 여기도 고친다. test와 holdout은 보내지 않는다.
    assert splits == {"eval-train": {"train"}, "pairs-v1-train": {"train"}, "pairs-v1-validation": {"validation"}}
    ids = [run.eval_v1.test_id(item) for name in run.SETS for item in run.items(name)]
    assert len(set(ids)) == len(ids)
    assert {run.eval_v1.test_id(item) for item in run.pairs_v1.build_items()} <= set(ids)
    with pytest.raises(KeyError):
        run.items("holdout")


def test_order_does_not_tell_the_label() -> None:
    for name in run.SPLIT_OF:
        ids = [run.eval_v1.test_id(item) for item in run.items(name)]
        assert ids == sorted(ids)


def test_request_is_the_one_the_set_describes() -> None:
    for name in run.SETS:
        for item in run.items(name):
            request, spec = run.request_of(item), run.eval_v1.request(item)
            marked = {**spec["headers"], run.base.generate.TEST_ID_HEADER: run.eval_v1.test_id(item)}
            assert (request.method, request.uri, request.headers) == (spec["method"], spec["uri"], marked)
            assert request.body == spec.get("data", "")


def test_nothing_is_excluded_when_the_rules_hold(tmp_path: Path) -> None:
    write(tmp_path, {})
    assert run.rules_of(tmp_path) == {"excluded": [], "differs": []}


@pytest.mark.parametrize("name", run.SPLIT_OF)
def test_request_near_the_holdout_is_excluded(tmp_path: Path, name: str) -> None:
    write(tmp_path, {first(name): ["932250"]})
    found = run.rules_of(tmp_path)
    assert [(row["testId"], row["set"]) for row in found["excluded"]] == [(first(name), name)]
    assert [row["testId"] for row in found["differs"]] == [first(name)]


def test_other_unexpected_rule_is_reported_but_kept(tmp_path: Path) -> None:
    write(tmp_path, {first("pairs-v1-validation"): ["930120"]})
    found = run.rules_of(tmp_path)
    assert (found["excluded"], [row["testId"] for row in found["differs"]]) == ([], [first("pairs-v1-validation")])


def test_missing_record_stops(tmp_path: Path) -> None:
    # 기록이 없는 요청은 932에 걸렸는지 알 수 없다. 조용히 넘어가면 쓰게 된다.
    write(tmp_path, {}, drop=first("pairs-v1-train"))
    with pytest.raises(SystemExit, match="관측 기록"):
        run.rules_of(tmp_path)


def test_values_that_differ_from_the_written_set_are_not_sent(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    kept = run.pairs_v1.build_items()[1:]
    monkeypatch.setattr(run.pairs_v1, "build_items", lambda: kept)
    with pytest.raises(SystemExit, match="just reqset"):
        run.prepare(tmp_path)


def test_wrong_requests_are_found() -> None:
    seen = {"a": [record("a", ["942100"])], "b": [record("b", [])]}
    status = {"a": "200", "b": "200"}
    assert run.wrong_of("observe", status, seen, seen, ["942100"]) == []
    blocked = {"a": [record("a", ["942100"], denied=True)], "b": [record("b", [])]}
    assert run.wrong_of("block", status, blocked, seen, ["942100"]) == []

    def ids(mode: str, code: dict[str, str], logs: Any) -> list[str]:
        return [row["testId"] for row in run.wrong_of(mode, code, logs, seen, ["942100"])]

    assert ids("block", status, seen) == ["a"]  # 막혔어야 하는데 통과했다.
    assert ids("observe", status, blocked) == ["a"]  # 관측인데 막혔다.
    assert ids("observe", status, {"a": seen["a"]}) == ["b"]  # 로그가 없다.
    assert ids("observe", status, {**seen, "b": seen["b"] * 2}) == ["b"]  # 로그가 둘이다.
    assert ids("observe", {**status, "b": "none"}, seen) == ["b"]  # 답이 없다.


def test_only_the_text_may_differ_from_the_last_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    before, after = tmp_path / "before", tmp_path / "after"
    monkeypatch.setattr(run, "BEFORE", before)

    def save(folder: Path, lines: list[str]) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "audit.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    for mode in run.MODES:
        old = [record("a", ["942290"], "$in.0"), record("b", ["942100"]), record("c", ["942100"])]
        new = [record("a", ["942290"], "$in.1"), record("b", ["942190"]), record("c", ["942100"])]
        save(before / mode / "train", old)
        save(after / mode / "eval-train", new)
    for row in run.compare(after).values():
        assert [d["testId"] for d in row["differs"]] == ["b"]
        assert [d["testId"] for d in row["textOnly"]] == ["a"]
