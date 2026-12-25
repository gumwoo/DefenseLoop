import json
from collections import defaultdict
from pathlib import Path

import build_golden
import pytest


def log(action: str, stopped_by: str | None, *matched: str) -> dict[str, object]:
    return {"action": action, "stoppedBy": stopped_by, "matchedRules": sorted(matched)}


@pytest.mark.parametrize(
    ("record", "decision"),
    [
        (log("ALLOW", None), "pass"),
        (log("ALLOW", None, "949110"), "pass"),
        (log("ALLOW", None, "911100", "942100"), "matched"),
        (log("ALLOW", None, "920440", "942100"), "unknown"),
        (log("BLOCK", "942100"), "content"),
        (log("BLOCK", "942100", "911100"), "content"),
        (log("BLOCK", "911100"), "policy"),
        (log("BLOCK", "949110", "911100", "942100"), "mixed"),
        (log("BLOCK", "200002"), "other"),
    ],
)
def test_decision_follows_the_label_guide(record: dict[str, object], decision: str) -> None:
    assert build_golden.decision_of(record) == decision


def test_request_stopped_by_the_image_is_not_an_incident() -> None:
    assert build_golden.stopped_by_image(log("BLOCK", None))
    assert build_golden.stopped_by_image(log("BLOCK", "200002"))
    assert not build_golden.stopped_by_image(log("BLOCK", "942100"))
    assert not build_golden.stopped_by_image(log("ALLOW", None))


@pytest.mark.parametrize(
    ("decision", "impact", "rules", "reasons"),
    [
        # 규칙에 걸려 통과한 공격은 앱 영향을 몰라도 차단이 정답이다(라벨 기준서 6절의 예외).
        ("matched", "unknown", ("942100",), []),
        ("matched", "unknown", ("911100", "942100"), []),
        ("matched", "none", ("942100",), []),
        # 막을 규칙이 없거나, 모두 정상 요청에도 걸리는 규칙이면 넘긴다.
        ("pass", "unknown", (), [1, 3]),
        ("matched", "unknown", ("911100",), [1, 3]),
        ("matched", "unknown", ("941390",), [1, 4]),
        ("matched", "none", ("941390",), [4]),
        ("matched", "unknown", ("941390", "942100"), []),
        # 분류하지 않은 규칙이 함께 걸려 판정을 모르면 그것도 1번이다.
        ("unknown", "unknown", ("920440", "942100"), [1]),
        ("unknown", "none", ("920440", "942100"), [1]),
    ],
)
def test_reason_to_hand_over_a_miss(decision: str, impact: str, rules: tuple[str, ...], reasons: list[int]) -> None:
    findings = {"assetExposed": "exposed", "wafDecision": decision, "appImpact": impact}
    others = build_golden.cannot_block(rules, frozenset({"941390"}))
    assert build_golden.with_unknowns(findings, others) == reasons


@pytest.mark.parametrize(
    ("decision", "impact", "by_hand", "reasons"),
    [
        # 사람은 2~4번만 적는다. 1번은 주 평가(앱 영향 unknown)와 보조 실험(아는 값)에서 다르게 붙는다.
        ("matched", "unknown", [4], [1, 4]),
        ("matched", "none", [4], [4]),
        ("matched", "unknown", [], []),
        ("pass", "unknown", [], [1]),
    ],
)
def test_reason_given_by_a_person(decision: str, impact: str, by_hand: list[int], reasons: list[int]) -> None:
    findings = {"assetExposed": "exposed", "wafDecision": decision, "appImpact": impact}
    assert build_golden.with_unknowns(findings, by_hand) == reasons


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"12345678": {"manualReasons": [4]}}, "세트에 없는 사건"),
        ({"known": {"manualReasons": [1, 4]}}, "2, 3, 4만"),
        ({"known": {"reasons": [4]}}, "2, 3, 4만"),
    ],
)
def test_wrong_override_stops(overrides: dict[str, object], message: str) -> None:
    with pytest.raises(SystemExit, match=message):
        build_golden.check_overrides(overrides, {"known"})


def test_app_response_does_not_tell_the_label() -> None:
    """통과한 요청이면 공격이든 정상이든 앱의 응답이 붙는다. 고정 테스트가 들어 있어 실패해도 사건은 숨긴다."""
    folder = build_golden.OUT / "app"
    evidence = {row["id"]: row for row in build_golden.read_jsonl(folder / "evidence.jsonl")}
    wrong = False
    for incident in build_golden.read_jsonl(folder / "incidents.jsonl"):
        rows = [evidence[name] for name in incident["evidenceIds"]]
        logs = [row["id"] for row in rows if row["source"] == "WAF_LOG"]
        answered = [json.loads(row["content"])["requestEvidenceId"] for row in rows if row["source"] == "APP_RESPONSE"]
        passed = json.loads(evidence[logs[0]]["content"])["action"] == "ALLOW"
        wrong |= answered != (logs if passed else [])
    assert not wrong


def test_same_request_passing_in_both_runs_is_one_incident() -> None:
    raw = build_golden.read_raw(build_golden.RAW, ["validation"])
    items = [item for item in build_golden.eval_v1.build_items() if item.split == "validation"]
    name = next(build_golden.eval_v1.test_id(item) for item in items if item.label == "attack")
    for mode in build_golden.MODES:
        # 분류하지 않은 규칙이 함께 걸려 판정이 unknown이어도 마찬가지다.
        raw.logs[mode][name] |= {"action": "ALLOW", "stoppedBy": None, "matchedRules": ["920440", "942100"]}
    cases = build_golden.cases_of(raw, items, defaultdict(str))
    assert [case.mode for case in cases if case.test_ids == [name]] == ["observe"]


def test_instant_is_written_like_java() -> None:
    assert build_golden._instant(1_798_038_673_635_802_484) == "2026-12-23T15:11:13.635802Z"
    assert build_golden._instant(1_798_038_673_635_000_999) == "2026-12-23T15:11:13.635Z"
    assert build_golden._instant(1_798_038_673_000_000_000) == "2026-12-23T15:11:13Z"


def test_log_value_is_unescaped() -> None:
    error = (
        '[client "1.1.1.1"] Coraza: Access denied (phase 2). x [id "942100"] [rev ""] [msg "m"] '
        '[data "a \\"b\\" \\u003c \\x80"] [severity "critical"]'
    )
    line = {
        "transaction": {
            "unix_timestamp": 1_000_000_000_000_000_000,
            "is_interrupted": True,
            "request": {"method": "GET", "uri": "/a?", "headers": {"x-defenseloop-test-id": ["v1-1"]}},
        },
        "messages": [{"error_message": error}],
    }
    test_id, content = build_golden.read_log(json.dumps(line))
    assert test_id == "v1-1"
    assert content["stoppedBy"] == "942100"
    assert content["matchedRules"] == []
    assert content["query"] is None
    assert content["matchedData"] == [{"ruleId": "942100", "text": 'a "b" < \ufffd'}]


def test_difference_names_the_changed_file(tmp_path: Path) -> None:
    made, kept = tmp_path / "made", tmp_path / "kept"
    for folder, text in ((made, "1"), (kept, "2")):
        folder.mkdir()
        (folder / "a").write_text(text)
        (folder / "same").write_text("=")
    (kept / "decisions.json").write_text("{}")
    assert build_golden.differences(made, kept) == ["a"]
