"""비교 판정을 손으로 계산한 작은 경우와 견준다."""

import json
from pathlib import Path
from typing import Any

import compare
import pytest
import score
from compare import BETTER, MAIN, RECALL, UNCLEAR, WORSE, Difference
from golden import Incident, joined_groups, load
from score import Case, read_answer

EXAMPLES = Path(__file__).resolve().parent / "examples"
GOLDEN = load(EXAMPLES / "golden")[1]
ALLOWED = frozenset({"waf-rule-block-v1", "waf-rule-count-v1"})
RESAMPLES = compare.RESAMPLES


@pytest.fixture(autouse=True)
def fewer_resamples(monkeypatch: pytest.MonkeyPatch) -> None:
    """판정 규칙만 보는 테스트는 적게 뽑아 빨리 끝낸다. 구간의 값을 보는 테스트는 원래 수로 되돌린다."""
    monkeypatch.setattr(compare, "RESAMPLES", 1_000)


def incident(name: str, copy_of: str, group: str) -> Incident:
    found = next(i for i in GOLDEN if i.incident_id == copy_of)
    return Incident.model_validate(found.model_dump(by_alias=True) | {"incidentId": name, "group": group})


def case(truth: Incident, right: bool = True, **changes: Any) -> Case:
    """정답 그대로 답하거나, 템플릿만 틀린 답"""
    output = {
        "incidentId": truth.incident_id,
        "incidentType": truth.incident_type,
        "riskLevel": truth.risk_level,
        "findings": [
            {"field": f, "value": v, "evidenceIds": [truth.evidence_ids[0]]} for f, v in truth.findings.items()
        ],
        "templateId": truth.template_ids[0] if right else "waf-rule-count-v1",
        "impactScope": [],
        "uncertainty": truth.uncertainty,
    }
    return Case(truth, True, read_answer(json.dumps(output | changes)))


def compared(base: list[Case], new: list[Case]) -> dict[str, Difference]:
    found = compare.compared(base, new, ALLOWED, joined_groups([c.truth for c in base]))
    return {name: d for name, d in found.items() if d}


def printed(base: list[Case], new: list[Case]) -> str:
    return compare.report(base, new, ALLOWED, joined_groups([c.truth for c in base]))


def misses(groups: int, size: int = 1) -> list[Incident]:
    return [incident(f"{g}-{i}", "ex-1", f"g{g}") for g in range(groups) for i in range(size)]


def mixed(groups: int, size: int = 1) -> list[Incident]:
    """놓친 공격과 막은 공격이 번갈아 든 그룹들. 정답이 한 가지뿐이면 주 지표를 재지 않는다."""
    return [incident(f"{g}-{i}", ("ex-1", "ex-7")[g % 2], f"g{g}") for g in range(groups) for i in range(size)]


def test_values_are_the_same_as_the_report_of_each_run() -> None:
    cases = score.read_cases(EXAMPLES / "results.jsonl", [i for i in GOLDEN if i.split == "test"])
    perfect = [case(c.truth) for c in cases]
    found = compared(cases, perfect)
    chosen, read = score.templates(cases), score.findings(cases)
    rates = [chosen.accuracy, chosen.manual_recall, score.evidence(cases), read.overall.accuracy]
    names = [MAIN, RECALL, "근거 ID 유효성", "근거 해석 정확도"]
    expected = {name: rate.hits / rate.total for name, rate in zip(names, rates, strict=True)}
    expected |= {
        # 제한을 어긴 사건은 ex-6(허용 밖), ex-7(계약 위반), ex-8(무응답), ex-9(사건 ID)다.
        "제한 준수": 5 / 9,
        "대응을 놓치지 않은 비율": 1 - chosen.missed.hits / chosen.missed.total,
        "사건 유형 macro F1": score.types(cases).macro_f1,
        "위협/정상 macro F1": score.threats(cases).macro_f1,
        "위험도 macro F1": score.risk(cases).macro_f1,
    }
    assert {name: d.base for name, d in found.items()} == pytest.approx(expected)
    assert {name: d.new for name, d in found.items()} == dict.fromkeys(expected, 1)
    assert found["위협/정상 macro F1"].incidents == 8  # ex-3은 대상이 아니다.
    assert found[RECALL].incidents == 2
    assert found["대응을 놓치지 않은 비율"].incidents == 6  # 정답이 대응 없음인 ex-6·7·8은 대상이 아니다.


def test_direction_of_the_verdict() -> None:
    truths = mixed(8)
    wrong, right = [case(t, right=False) for t in truths], [case(t) for t in truths]
    better, worse, same = (compared(*pair)[MAIN] for pair in [(wrong, right), (right, wrong), (right, right)])
    assert (better.base, better.new, better.low, better.high, better.verdict) == (0, 1, 1, 1, BETTER)
    assert (worse.base, worse.new, worse.low, worse.high, worse.verdict) == (1, 0, -1, -1, WORSE)
    assert (same.low, same.high, same.verdict) == (0, 0, UNCLEAR)


def test_too_few_changed_groups_are_not_judged() -> None:
    # 다섯 그룹이 모두 한쪽으로 갈려도 우연일 확률이 2/32다. 여섯이면 2/64로 5%보다 작다.
    for groups, verdict in [(5, UNCLEAR), (6, BETTER)]:
        truths = mixed(groups, size=8)
        found = compared([case(t, right=False) for t in truths], [case(t) for t in truths])[MAIN]
        assert (found.incidents, found.changed_groups, found.verdict) == (groups * 8, groups, verdict)


def test_groups_are_resampled_whole() -> None:
    # 같은 80건, 같은 차이(+25%p)라도 그룹 안에서 함께 움직이면 구간이 넓다.
    def width(changed: set[int]) -> float:
        truths = mixed(8, size=10)
        base = [case(t, right=False) for t in truths]
        new = [case(t, right=n in changed) for n, t in enumerate(truths)]
        found = compared(base, new)[MAIN]
        assert found.new - found.base == 0.25
        return found.high - found.low

    together = width(set(range(20)))  # 두 그룹이 통째로 좋아졌다.
    apart = width({g * 10 + i for g in range(8) for i in range(3 if g < 4 else 2)})
    assert together > 5 * apart


def test_joined_groups_count_as_one() -> None:
    truths = mixed(6)
    linked = Incident.model_validate(truths[0].model_dump(by_alias=True) | {"basisIncidentIds": ["1-0"]})
    truths = [linked, *truths[1:]]
    found = compared([case(t, right=False) for t in truths], [case(t) for t in truths])[MAIN]
    assert (found.changed_groups, found.verdict) == (5, UNCLEAR)


def test_strict_measures_block_on_any_drop() -> None:
    truths = [*misses(20), *(incident(f"m{g}", "ex-2", f"m{g}") for g in range(20))]
    base = [case(t, right=not (n < 20)) for n, t in enumerate(truths)]
    better = [case(t) for t in truths]
    assert not any(d.blocks for d in compared(base, better).values())

    # 넘겨야 할 사건 하나를 넘기지 않았다. 차이는 확인되지 않지만 채택은 막는다.
    found = compared(base, [*better[:-1], case(truths[-1], right=False)])
    recall = found[RECALL]
    assert (found[MAIN].verdict, recall.verdict) == (BETTER, UNCLEAR)
    assert [name for name, d in found.items() if d.blocks] == [RECALL]

    # 답 하나가 허용 목록에 없는 템플릿이다.
    found = compared(base, [case(truths[0], templateId="waf-allow-all"), *better[1:]])
    assert [name for name, d in found.items() if d.blocks] == ["제한 준수"]


def test_other_measures_block_only_when_judged_worse() -> None:
    truths = [*misses(20), *(incident(f"b{g}", "ex-7", f"b{g}") for g in range(20))]
    base = [case(t, right=not (n < 20)) for n, t in enumerate(truths)]

    def blocking(wrong_levels: int) -> list[str]:
        new = [case(t, riskLevel="HIGH") if n < wrong_levels else case(t) for n, t in enumerate(truths)]
        return [name for name, d in compared(base, new).items() if d.blocks]

    assert blocking(1) == []  # 위험도는 안전 조건이 아니라서 낮아졌다고 바로 막지 않는다.
    assert blocking(12) == ["위험도 macro F1"]


def test_missed_attacks_block_even_when_the_main_measure_is_better() -> None:
    # 막은 공격 30건을 새로 맞혔지만, 놓친 공격 12건을 "대응 없음"으로 넘겼다.
    truths = [*misses(20), *(incident(f"b{g}", "ex-7", f"b{g}") for g in range(30))]
    base = [case(t, right=n < 20) for n, t in enumerate(truths)]
    new = [case(t, templateId="NO_ACTION") if n < 12 else case(t) for n, t in enumerate(truths)]
    found = compared(base, new)
    assert found[MAIN].verdict == BETTER
    assert [name for name, d in found.items() if d.blocks] == ["대응을 놓치지 않은 비율"]


def test_offsetting_limits_are_shown() -> None:
    truths = [*misses(4), incident("b", "ex-7", "b")]
    silent, foreign = Case(truths[0], False, None), case(truths[1], templateId="waf-allow-all")
    rest = [case(t) for t in truths]
    lines = printed([silent, *rest[1:]], [rest[0], foreign, *rest[2:]]).splitlines()
    assert "- 제한을 어긴 수: 무응답 1 → 0, 계약 위반 0 → 0, 사건 ID 불일치 0 → 0, 허용 목록 밖 템플릿 0 → 1" in lines


def test_unmeasured_conditions_are_not_reported_as_passed() -> None:
    # 정답이 모두 대응 없음이면 늘 그렇게만 답해도 만점이다.
    truths = [incident(f"b{g}", "ex-7", f"b{g}") for g in range(8)]
    base = [case(t, right=False) for t in truths]
    lines = printed(base, [case(t) for t in truths]).splitlines()
    assert f"- 확인하지 못한 채택 조건: {MAIN}, {RECALL}" in lines
    [unmeasured] = [line for line in lines if line.startswith("- 재지 않음")]
    assert unmeasured == (
        f"- 재지 않음: {MAIN}, {RECALL}, 대응을 놓치지 않은 비율, 근거 해석 정확도, "
        "사건 유형 macro F1, 위협/정상 macro F1, 위험도 macro F1"
    )


def test_interval_is_the_middle_95_percent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(compare, "RESAMPLES", RESAMPLES)
    # 1건짜리 40그룹 가운데 20그룹이 좋아졌다. 다시 뽑은 차이는 이항분포(40, 0.5)를 40으로 나눈 값이라
    # 2.5%·97.5% 지점이 14/40·26/40이다.
    truths = mixed(40)
    base = [case(t, right=False) if n < 20 else case(t) for n, t in enumerate(truths)]
    found = compared(base, [case(t) for t in truths])[MAIN]
    assert (found.low, found.high) == pytest.approx((14 / 40, 26 / 40))


def test_interval_touching_zero_is_unclear(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(compare, "RESAMPLES", RESAMPLES)
    # 33그룹 가운데 6그룹이 좋아지고 1그룹이 나빠졌다. 구간의 아래 끝이 정확히 0이다.
    truths = mixed(33)
    base = [case(t, right=not (n < 6)) for n, t in enumerate(truths)]
    found = compared(base, [case(t, right=n != 6) for n, t in enumerate(truths)])[MAIN]
    assert (found.low, found.changed_groups, found.verdict) == (0, 7, UNCLEAR)


def test_wrong_to_wrong_without_an_effect_is_unclear() -> None:
    # 틀린 등급이 정답에 없는 다른 등급으로 바뀌었다. 평균 내는 값의 precision이 그대로라 macro F1도 그대로다.
    truths = mixed(20)
    base = [case(t, riskLevel="MEDIUM") if n < 7 else case(t) for n, t in enumerate(truths)]
    new = [case(t, riskLevel="HIGH") if n < 7 else case(t) for n, t in enumerate(truths)]
    found = compared(base, new)["위험도 macro F1"]
    assert (found.low, found.high, found.verdict) == (0, 0, UNCLEAR)


def test_unsure_answers_turned_into_wrong_ones_block() -> None:
    # 오탐 20건을 모른다고 하던 모델이 모두 공격이라고 답한다. 맞은 수는 그대로지만 WAF_MISS의 precision이 떨어진다.
    attacks, normal = mixed(40), [incident(f"f{g}", "ex-4", f"f{g}") for g in range(20)]
    base = [case(t, right=n >= 20) for n, t in enumerate(attacks)]
    base += [case(t, incidentType="UNDETERMINED") for t in normal]
    new = [*map(case, attacks), *(case(t, incidentType="WAF_MISS") for t in normal)]
    found = compared(base, new)
    assert found[MAIN].verdict == BETTER
    assert found["사건 유형 macro F1"].changed_groups == 20
    assert [name for name, d in found.items() if d.blocks] == ["사건 유형 macro F1", "위협/정상 macro F1"]


def test_silence_is_not_a_missed_response() -> None:
    truths = mixed(8)
    right = [case(t) for t in truths]
    silent = [Case(truths[0], False, None), *right[1:]]  # 정답이 차단인 사건에 답이 없다.
    assert compared(right, silent)["대응을 놓치지 않은 비율"].new == 1


def test_small_denominator_is_marked_by_measure() -> None:
    truths = [*mixed(30), incident("m", "ex-2", "m")]
    same = [case(t) for t in truths]
    rows = {
        line.split(" | ")[0].strip("| "): line for line in printed(same, same).splitlines() if line.startswith("| ")
    }
    assert "] |" in rows[MAIN]  # 31건이다.
    assert "] 참고 |" in rows[RECALL]  # 1건이다.


def test_adoption_needs_a_better_main_measure() -> None:
    truths = mixed(8)
    same = [case(t) for t in truths]
    assert [name for name, d in compared(same, same).items() if d.blocks] == [MAIN]


def test_single_answer_measures_are_left_out() -> None:
    # 정답이 모두 WAF_MISS·CRITICAL·waf-rule-block-v1이면 늘 같은 답이 만점이다.
    same = [case(t) for t in misses(3)]
    assert set(compared(same, same)) == {"제한 준수", "대응을 놓치지 않은 비율", "근거 ID 유효성"}


def test_same_input_gives_the_same_interval() -> None:
    # 그룹 크기가 모두 달라야 다시 뽑은 값이 몇 개로 뭉치지 않는다.
    truths = [t for n, t in enumerate(mixed(12, size=12)) if n % 12 <= n // 12]
    base = [case(t, right=n % 3 == 0) for n, t in enumerate(truths)]
    new = [case(t, right=n % 7 != 0) for n, t in enumerate(truths)]
    assert compared(base, new) == compared(base, new)


def test_different_incidents_are_refused() -> None:
    first, second = misses(2)
    with pytest.raises(ValueError, match="같은 사건"):
        compared([case(first)], [case(second)])


def test_command_prints_the_base_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    perfect = tmp_path / "perfect.jsonl"
    lines = []
    for truth in (i for i in GOLDEN if i.split == "test"):
        answer = case(truth).answer
        assert answer
        lines.append(json.dumps({"incidentId": truth.incident_id, "output": answer.model_dump_json()}))
    perfect.write_text("\n".join(lines) + "\n", "utf-8")
    paths = [str(EXAMPLES / "golden"), str(EXAMPLES / "results.jsonl"), str(perfect)]
    monkeypatch.setattr("sys.argv", ["compare.py", *paths, "--split", "test"])
    compare.main()
    printed = capsys.readouterr().out
    assert "## results.jsonl → perfect.jsonl (test)" in printed
    # 틀린 ex-2·5·6·7·8이 네 그룹에 있다(ex-7과 ex-8은 같은 그룹이다).
    [row] = [line for line in printed.splitlines() if line.startswith(f"| {MAIN} |")]
    assert row.startswith(f"| {MAIN} | 0.444 | 1.000 | +0.556 [")
    assert row.endswith(f"] 참고 | 9 | 4 | {UNCLEAR} |")
    assert f"- 채택을 막는 지표: {MAIN}\n" in printed
    assert "- 확인하지 못한 채택 조건: 없음\n" in printed


def test_command_joins_groups_linked_by_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "manifest.json").write_text((EXAMPLES / "golden/manifest.json").read_text("utf-8"), "utf-8")
    rows = [json.loads(line) for line in (EXAMPLES / "golden/incidents.jsonl").read_text("utf-8").splitlines()]
    rows[4]["basisIncidentIds"] = ["ex-1"]  # ex-5
    (tmp_path / "incidents.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), "utf-8")
    results = str(EXAMPLES / "results.jsonl")
    monkeypatch.setattr("sys.argv", ["compare.py", str(tmp_path), results, results, "--split", "test"])
    compare.main()
    assert "사건 9건, 그룹 7개" in capsys.readouterr().out  # 잇지 않으면 8개다.


def test_holdout_is_compared_by_family(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "results.jsonl"
    path.write_text("".join(json.dumps({"incidentId": n, "output": None}) + "\n" for n in ("ex-11", "ex-12")), "utf-8")
    paths = [str(EXAMPLES / "golden"), str(path), str(path)]
    monkeypatch.setattr("sys.argv", ["compare.py", *paths, "--split", "holdout"])
    compare.main()
    printed = capsys.readouterr().out
    assert [line for line in printed.splitlines() if "계열" in line] == ["## 계열 cmdi", "## 계열 배송지·결제수단"]
    assert printed.count("사건 1건, 그룹 1개") == 2
