"""새 유형 요청을 보내는 스크립트가 보낼 것과 쓰지 않을 것을 맞게 고르는지 본다. 요청은 보내지 않는다.

저장소 루트에서 실행: uv run --project services/agent pytest -p no:cacheprovider experiments/run-types-v1-local
"""

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import run


def record(test_id: str, rules: list[str]) -> str:
    """Coraza 감사 로그 한 줄. 읽는 칸만 넣는다."""
    messages = [{"error_message": f'[client "127.0.0.1"] Coraza: Warning. [id "{rule}"]'} for rule in rules]
    request = {"headers": {"x-defenseloop-test-id": [test_id]}}
    return json.dumps({"transaction": {"request": request, "is_interrupted": False}, "messages": messages})


def write(out: Path, extra: dict[str, list[str]], drop: str = "") -> dict[str, Any]:
    """예측대로 걸린 관측 기록에 규칙을 더하거나 한 건을 뺀다."""
    by_id = {}
    for name in run.SPLIT_OF:
        lines = []
        for item in run.items(name):
            test_id = run.eval_v1.test_id(item)
            by_id[test_id] = item
            method = [] if item.slot.method in run.eval_v1.CRS_ALLOWED_METHODS else [run.METHOD_RULE]
            if test_id != drop:
                lines.append(record(test_id, [*run.types_v1.predicted(item), *method, *extra.get(test_id, [])]))
        folder = out / "observe" / name
        folder.mkdir(parents=True)
        (folder / "audit.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return by_id


def test_every_request_is_sent_once_and_only_from_open_splits() -> None:
    splits = {name: {item.split for item in run.items(name)} for name in run.SETS}
    # 세트를 더하면 여기도 고친다. test와 holdout은 보내지 않는다.
    assert splits == {"eval-train": {"train"}, "types-v1-train": {"train"}, "types-v1-validation": {"validation"}}
    ids = [run.eval_v1.test_id(item) for name in run.SETS for item in run.items(name)]
    assert len(set(ids)) == len(ids)
    assert {run.eval_v1.test_id(item) for item in run.types_v1.build_items()} <= set(ids)
    with pytest.raises(KeyError):
        run.items("holdout")


def test_order_does_not_tell_the_label() -> None:
    # 공격을 먼저 보내면 로그의 시각만 보고 라벨을 안다.
    for name in run.SPLIT_OF:
        ids = [run.eval_v1.test_id(item) for item in run.items(name)]
        assert ids == sorted(ids)


def test_nothing_is_excluded_when_the_prediction_holds(tmp_path: Path) -> None:
    write(tmp_path, {})
    assert run.rules_of(tmp_path) == {"excluded": [], "differs": []}


@pytest.mark.parametrize("name", run.SPLIT_OF)
@pytest.mark.parametrize("rule", ["932100", "932250"])
def test_request_near_the_holdout_is_excluded(tmp_path: Path, name: str, rule: str) -> None:
    chosen = run.eval_v1.test_id(run.items(name)[0])
    by_id = write(tmp_path, {chosen: [rule]})
    found = run.rules_of(tmp_path)
    rules = sorted([*run.types_v1.predicted(by_id[chosen]), rule])
    assert found["excluded"] == [{"testId": chosen, "set": name, "rules": rules}]
    assert [row["testId"] for row in found["differs"]] == [chosen]


def test_other_unexpected_rule_is_reported_but_kept(tmp_path: Path) -> None:
    chosen = run.eval_v1.test_id(run.items("types-v1-validation")[0])
    write(tmp_path, {chosen: ["942100"]})
    found = run.rules_of(tmp_path)
    assert found["excluded"] == []
    assert [row["testId"] for row in found["differs"]] == [chosen]


def test_predicted_rule_that_did_not_match_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write(tmp_path, {})
    before = run.types_v1.predicted
    chosen = run.items("types-v1-train")[0]
    monkeypatch.setattr(run.types_v1, "predicted", lambda i: before(i) | ({"999999"} if i == chosen else set()))
    assert [row["testId"] for row in run.rules_of(tmp_path)["differs"]] == [run.eval_v1.test_id(chosen)]


def test_missing_record_stops(tmp_path: Path) -> None:
    # 기록이 없는 요청은 932에 걸렸는지 알 수 없다. 조용히 넘어가면 쓰게 된다.
    write(tmp_path, {}, drop=run.eval_v1.test_id(run.items("types-v1-train")[0]))
    with pytest.raises(SystemExit, match="관측 기록"):
        run.rules_of(tmp_path)


def test_unknown_record_stops(tmp_path: Path) -> None:
    write(tmp_path, {})
    path = tmp_path / "observe" / "types-v1-train" / "audit.jsonl"
    path.write_text(path.read_text(encoding="utf-8") + record("v1-other", []) + "\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="관측 기록"):
        run.rules_of(tmp_path)


@pytest.fixture
def base(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    """main이 바꿔 끼우는 이름을 시험이 끝나면 되돌린다."""
    for name in ("SETS", "items", "environment"):
        monkeypatch.setattr(run.base, name, getattr(run.base, name))
    monkeypatch.setattr("sys.argv", ["run.py", str(tmp_path)])
    return run.base


def test_main_sends_the_new_sets_and_writes_the_rules(
    base: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    chosen = run.eval_v1.test_id(run.items("types-v1-train")[0])

    def sent() -> None:
        assert (base.SETS, base.items, base.environment) == (run.SETS, run.items, run.environment)
        write(tmp_path, {chosen: ["932100"]})

    monkeypatch.setattr(base, "main", sent)
    run.main()
    found = json.loads((tmp_path / "rules.json").read_text(encoding="utf-8"))
    assert [row["testId"] for row in found["excluded"]] == [chosen]


def test_stopped_run_leaves_no_rules(base: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def stopped() -> None:
        write(tmp_path, {})
        raise SystemExit("어긋난 요청이 있다")

    monkeypatch.setattr(base, "main", stopped)
    with pytest.raises(SystemExit):
        run.main()
    assert not (tmp_path / "rules.json").exists()


def test_values_that_differ_from_the_written_set_are_not_sent(base: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    kept = run.types_v1.build_items()[1:]
    monkeypatch.setattr(run.types_v1, "build_items", lambda: kept)
    monkeypatch.setattr(base, "main", lambda: pytest.fail("보내면 안 된다"))
    with pytest.raises(SystemExit, match="just reqset"):
        run.main()


def test_environment_names_the_set_that_was_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    hashes = {"eval-v1/train/attack.yaml": "1", "train-v1/requests.jsonl": "2"}
    monkeypatch.setattr(run, "base_environment", lambda note: {"note": note, "requestSetSha256": dict(hashes)})
    text = (run.REQUESTS / "types-v1" / "requests.jsonl").read_text(encoding="utf-8")
    assert run.environment("메모")["requestSetSha256"] == {
        "eval-v1/train/attack.yaml": "1",
        "types-v1/requests.jsonl": hashlib.sha256(text.encode()).hexdigest(),
    }
