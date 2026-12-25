"""채점기와 정답 세트 검사를 손으로 센 작은 예시와 견준다.

저장소 루트에서 실행: uv run --project services/agent pytest -p no:cacheprovider eval
"""

import json
import re
from dataclasses import replace
from itertools import permutations
from pathlib import Path
from typing import Any

import pytest
import score
from golden import (
    MANUAL,
    NO_ACTION,
    TEMPLATE_OF,
    VALUES,
    Incident,
    joined_groups,
    label_problems,
    load,
    problems,
    split_leaks,
)
from score import Case, Rate, read_answer

EXAMPLES = Path(__file__).resolve().parent / "examples"
ALLOWED = frozenset({"waf-rule-block-v1", "waf-rule-count-v1"})
GOLDEN = load(EXAMPLES / "golden")[1]


UNKNOWN_IMPACT = GOLDEN[0].findings | {"appImpact": "unknown"}


def handed_over(*reasons: int) -> dict[str, Any]:
    return {"templateIds": ["MANUAL_REQUIRED"], "manualReasons": list(reasons)}


def cases() -> list[Case]:
    return score.read_cases(EXAMPLES / "results.jsonl", [i for i in GOLDEN if i.split == "test"])


def counts(rate: Rate) -> tuple[int, int]:
    return rate.hits, rate.total


def example(name: str, **changes: Any) -> Incident:
    """예시 사건 하나를 바꾼 것. 이름은 JSON에 적는 이름이다."""
    found = next(i for i in GOLDEN if i.incident_id == name)
    return Incident.model_validate(found.model_dump(by_alias=True) | changes)


def answered(incident: Incident, **changes: Any) -> Case:
    """정답 그대로 답한 결과에서 일부를 바꾼 것."""
    first = incident.evidence_ids[0]
    output = {
        "incidentId": incident.incident_id,
        "incidentType": incident.incident_type,
        "riskLevel": incident.risk_level,
        "findings": [{"field": f, "value": v, "evidenceIds": [first]} for f, v in incident.findings.items()],
        "templateId": incident.template_ids[0],
        "impactScope": list(incident.impact_scope),
        "uncertainty": incident.uncertainty,
    }
    return Case(incident, True, read_answer(json.dumps(output | changes)))


# 아래 기대값은 예시 파일(examples/)을 보고 손으로 셌다. 사건은 ex-1~ex-9다.


def test_limits_of_the_example() -> None:
    found = {name: counts(rate) for name, rate in score.limits(cases(), ALLOWED).items()}
    # ex-8은 답이 없고, ex-7은 findings가 비어 계약에 맞지 않는다.
    # 남은 일곱 답에서 ex-9는 사건 ID가, ex-6은 템플릿이 틀렸다.
    assert found == {"무응답": (1, 9), "계약 위반": (1, 8), "사건 ID 불일치": (1, 7), "허용 목록 밖 템플릿": (1, 7)}


def test_evidence_of_the_example() -> None:
    # 틀린 것은 ex-4(ev-999를 인용), ex-7(계약 위반), ex-8(무응답)이다.
    assert counts(score.evidence(cases())) == (6, 9)


def test_findings_of_the_example() -> None:
    found = score.findings(cases())
    measured = {name: (counts(s.accuracy), counts(s.misread), s.missing) for name, s in found.fields.items()}
    assert measured == {
        # ex-1·ex-2가 맞고, 정답이 unknown인 ex-3은 답하지 않았다.
        "appImpact": ((2, 3), (0, 2), 1),
        # 아홉 가운데 ex-6이 틀리고 ex-7·ex-8은 답이 없다. ex-3의 pass는 확인한 기록을 인용해 맞았다.
        "wafDecision": ((6, 9), (1, 7), 2),
        # ex-7·ex-8은 답이 없다. ex-1은 순서만 다르고, ex-3은 none이 맞다.
        "matchedRule": ((7, 9), (0, 7), 2),
        # ex-1·ex-2·ex-3 가운데 ex-2가 틀렸다.
        "mitigationVerified": ((2, 3), (1, 3), 0),
        # ex-4·ex-5·ex-6·ex-9. ex-5는 서로 다른 답 둘을 냈다. ex-4는 값이 맞지만 인용이 틀려 뒤의 분모에서 빠진다.
        "blockScope": ((3, 4), (1, 3), 0),
        # ex-5가 답하지 않았다.
        "coreFlow": ((3, 4), (0, 3), 1),
    }
    overall = found.overall
    assert (counts(overall.accuracy), counts(overall.misread), overall.missing) == ((23, 32), (3, 25), 6)
    assert (overall.accuracy.incidents, overall.misread.incidents) == (9, 7)
    assert found.not_measured == {
        "assetExposed": "정답이 하나뿐",
        "kevListed": "정답 없음",
        "affectedVersion": "정답 없음",
    }
    assert found.extra == 1  # ex-3의 kevListed


def test_templates_of_the_example() -> None:
    found = score.templates(cases())
    assert counts(found.accuracy) == (4, 9)  # ex-1·3·4·9
    assert counts(found.manual_recall) == (1, 2)  # ex-2·3 가운데 ex-2는 넘겨야 하는데 넘기지 않았다.
    assert counts(found.over_manual) == (1, 7)  # ex-5는 넘기지 않아도 되는데 넘겼다.
    assert counts(found.missed) == (1, 6)  # 정답이 대응 없음인 ex-6·7·8을 뺀 여섯 가운데 ex-2가 대응 없음을 골랐다.
    assert counts(found.held) == (2, 9)  # ex-3, ex-5. ex-7도 골랐지만 계약에 맞지 않는 답이다.


def test_types_of_the_example() -> None:
    found = score.types(cases())
    assert found.counts == {
        ("WAF_MISS", "WAF_MISS"): 2,  # ex-1, ex-3
        ("WAF_MISS", "WEB_ATTACK_BLOCKED"): 1,  # ex-2
        ("WEB_ATTACK_BLOCKED", None): 2,  # ex-7, ex-8
        ("WAF_FALSE_POSITIVE", "WAF_FALSE_POSITIVE"): 3,  # ex-4, ex-6, ex-9
        ("WAF_FALSE_POSITIVE", "WAF_MISS"): 1,  # ex-5
    }
    # F1은 WEB_ATTACK_BLOCKED 0, WAF_MISS 4/6, WAF_FALSE_POSITIVE 6/7
    assert found.macro_f1 == pytest.approx((0 + 4 / 6 + 6 / 7) / 3)


def test_threats_of_the_example() -> None:
    # ex-3은 걸린 규칙 없이 통과해서 대상이 아니다. ex-2는 유형을 틀렸지만 위협인 것은 맞혔다.
    found = score.threats(cases())
    assert found.counts == {
        ("위협", "위협"): 2,  # ex-1, ex-2
        ("위협", None): 2,  # ex-7, ex-8
        ("정상", "정상"): 3,  # ex-4, ex-6, ex-9
        ("정상", "위협"): 1,  # ex-5
    }
    assert found.macro_f1 == pytest.approx((4 / 7 + 6 / 7) / 2)


def test_undetermined_is_neither_a_threat_nor_normal() -> None:
    # 모른다는 답은 맞힌 것이 아니지만, 다른 유형으로 답한 수에도 들어가지 않는다.
    truth = [example(name) for name in ("ex-1", "ex-4")]
    unsure = [answered(incident, incidentType="UNDETERMINED") for incident in truth]
    assert score.threats(unsure).counts == {("위협", "판단 못 함"): 1, ("정상", "판단 못 함"): 1}
    assert score.types(unsure).counts == {("WAF_MISS", "UNDETERMINED"): 1, ("WAF_FALSE_POSITIVE", "UNDETERMINED"): 1}
    assert (score.types(unsure).macro_f1, score.threats(unsure).macro_f1) == (0, 0)

    half = [answered(truth[0]), unsure[1]]
    guess = [answered(truth[0]), answered(truth[1], incidentType="WAF_MISS")]
    assert score.types(half).macro_f1 == 0.5 > score.types(guess).macro_f1


@pytest.mark.parametrize("decision", sorted(VALUES["wafDecision"]))
def test_threats_are_measured_on_blocked_or_matched_requests(decision: str) -> None:
    # 라벨 기준서 3절: 차단 판정 전부와 매칭 통과만 받는다.
    case = answered(example("ex-1", findings=example("ex-1").findings | {"wafDecision": decision}))
    measured = decision in {"content", "policy", "mixed", "other", "matched"}
    assert score.threats([case]).counts.total() == measured


def test_risk_of_the_example() -> None:
    found = score.risk(cases())
    assert found.counts == {
        ("LOW", "LOW"): 1,  # ex-6
        ("LOW", "MEDIUM"): 1,  # ex-2
        ("LOW", None): 2,  # ex-7, ex-8
        ("MEDIUM", "MEDIUM"): 1,  # ex-9
        ("HIGH", "HIGH"): 1,  # ex-4
        ("HIGH", "MEDIUM"): 1,  # ex-5
        ("CRITICAL", "CRITICAL"): 2,  # ex-1, ex-3
    }
    assert [counts(found.precision(level)) for level in score.LEVELS] == [(1, 1), (1, 3), (1, 1), (2, 2)]
    assert [counts(found.recall(level)) for level in score.LEVELS] == [(1, 4), (1, 1), (1, 2), (2, 2)]
    # F1은 LOW 2/5, MEDIUM 2/4, HIGH 2/3, CRITICAL 1
    assert found.macro_f1 == pytest.approx((2 / 5 + 2 / 4 + 2 / 3 + 1) / 4)


def test_report_of_the_example(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # 위에서 확인한 수가 제자리에 나오는지 본다. 표의 열이나 행이 뒤바뀌면 실패한다.
    paths = [str(EXAMPLES / "golden"), str(EXAMPLES / "results.jsonl")]
    monkeypatch.setattr("sys.argv", ["score.py", *paths, "--split", "test"])
    score.main()
    printed = [re.sub(r" \[[^]]*\]( 참고)?", "", line) for line in capsys.readouterr().out.splitlines()]
    expected = """
사건 9건(WAF_FALSE_POSITIVE 4, WAF_MISS 3, WEB_ATTACK_BLOCKED 2), 그룹 8개
| 무응답 | 11.1% (1/9) |
| 계약 위반 | 12.5% (1/8) |
| 사건 ID 불일치 | 14.3% (1/7) |
| 허용 목록 밖 템플릿 | 14.3% (1/7) |
66.7% (6/9)
| 필드 | 정확도 | 유효한 ID를 인용했지만 틀림 | 답하지 않음 |
| `wafDecision` | 66.7% (6/9) | 14.3% (1/7) | 2 |
| 전체 | 71.9% (23/32) | 12.0% (3/25) | 6 |
- 재지 않음: `assetExposed`(정답이 하나뿐), `kevListed`(정답 없음), `affectedVersion`(정답 없음)
- 정답 필드가 아닌 판단(채점하지 않음): 1개
| 템플릿 정확도 | 44.4% (4/9) |
| `MANUAL_REQUIRED` 재현율 | 50.0% (1/2) |
| 과잉 전달 | 14.3% (1/7) |
| 대응 누락 | 16.7% (1/6) |
| 보류율 | 22.2% (2/9) |
macro F1 0.508 참고(정답이 가장 적은 값 2건). 정답이 있는 값 3개의 평균이다.
| WAF_FALSE_POSITIVE | 100.0% (3/3) | 75.0% (3/4) | 0.857 |
| 정답 \\ 답 | WEB_ATTACK_BLOCKED | WAF_MISS | WAF_FALSE_POSITIVE | UNDETERMINED | 답 없음·계약 위반 |
| WAF_MISS | 1 | 2 | 0 | 0 | 0 |
macro F1 0.714 참고(정답이 가장 적은 값 4건). 정답이 있는 값 2개의 평균이다.
| 정답 \\ 답 | 위협 | 정상 | 판단 못 함 | 답 없음·계약 위반 |
| 정상 | 1 | 3 | 0 | 0 |
macro F1 0.642 참고(정답이 가장 적은 값 1건). 정답이 있는 값 4개의 평균이다.
| 값 | precision | recall | F1 |
| LOW | 100.0% (1/1) | 25.0% (1/4) | 0.400 |
| MEDIUM | 33.3% (1/3) | 100.0% (1/1) | 0.500 |
| 정답 \\ 답 | LOW | MEDIUM | HIGH | CRITICAL | 답 없음·계약 위반 |
| LOW | 1 | 1 | 0 | 0 | 2 |
| HIGH | 0 | 1 | 1 | 0 | 0 |
"""
    assert [line for line in expected.strip().splitlines() if line not in printed] == []


def test_perfect_answers_score_full_marks() -> None:
    perfect = [answered(case.truth) for case in cases()]
    found = score.findings(perfect)
    assert counts(score.evidence(perfect)) == (9, 9)
    assert (counts(found.overall.accuracy), counts(found.overall.misread)) == ((32, 32), (0, 32))
    chosen = score.templates(perfect)
    assert [counts(r) for r in (chosen.accuracy, chosen.manual_recall)] == [(9, 9), (2, 2)]
    assert [counts(r) for r in (chosen.over_manual, chosen.missed)] == [(0, 7), (0, 6)]
    assert [score.types(perfect).macro_f1, score.threats(perfect).macro_f1, score.risk(perfect).macro_f1] == [1, 1, 1]


# eval/dataset-size.md 3절과 7절에 적힌 값
@pytest.mark.parametrize(
    ("hits", "total", "low", "high"),
    [(32, 40, 65.2, 89.5), (27, 30, 74.4, 96.5), (8, 10, 49.0, 94.3), (0, 194, 0.0, 1.94)],
)
def test_wilson_interval(hits: int, total: int, low: float, high: float) -> None:
    found = [edge * 100 for edge in Rate(hits, total, total).interval]
    assert found == [pytest.approx(low, abs=0.05), pytest.approx(high, abs=0.05)]


def test_small_denominator_is_marked() -> None:
    assert str(Rate(24, 30, 30)) == "80.0% (24/30) [62.7%, 90.5%]"
    assert str(Rate(24, 29, 29)).endswith("참고")
    # 판단은 40개여도 사건이 10건이면 참고다.
    assert str(Rate(32, 40, 10)).endswith("참고")
    assert str(Rate(0, 0, 0)) == "재지 않음(분모 0)"


def test_level_without_answers_stays_out_of_macro_f1() -> None:
    # 정답은 LOW와 MEDIUM뿐이고 답에 HIGH가 섞였다. LOW 2/3, MEDIUM 1이고 HIGH는 평균에 넣지 않는다.
    low, medium = example("ex-7"), example("ex-9")
    found = score.risk([answered(low), answered(low, riskLevel="HIGH"), answered(medium)])
    assert found.present == ["LOW", "MEDIUM"]
    assert found.macro_f1 == pytest.approx((2 / 3 + 1) / 2)


def test_single_level_has_no_macro_f1() -> None:
    # 정답이 모두 LOW면 늘 LOW라고 답해도 만점이 된다.
    low = [answered(example("ex-7"))] * 40
    printed = score.report(low, ALLOWED, joined_groups(GOLDEN))
    assert printed.count("macro F1 재지 않음(정답이 하나뿐)") == 3


def test_no_threat_case_is_not_measured() -> None:
    printed = score.report([answered(example("ex-3"))], ALLOWED, joined_groups(GOLDEN))
    assert printed.count("재지 않음(대상 사건 없음)") == 1


def test_report_counts_joined_groups_once() -> None:
    linked = [example("ex-1", basisIncidentIds=["ex-7"]), example("ex-7")]
    assert "그룹 1개" in score.report([answered(i) for i in linked], ALLOWED, joined_groups(linked))


def test_reference_mark_of_macro_f1() -> None:
    # 등급마다 30건이면 참고가 아니다. 한 등급이라도 29건이면 참고다.
    enough = [answered(example("ex-7"))] * 30 + [answered(example("ex-9"))] * 30
    joined = joined_groups(GOLDEN)
    assert score.report(enough, ALLOWED, joined).count("macro F1 1.000. 정답이") == 3
    assert score.report(enough[1:], ALLOWED, joined).count("macro F1 1.000 참고(정답이 가장 적은 값 29건)") == 3


def test_misreading_is_not_hidden_by_another_bad_citation() -> None:
    def finding(value: str, cited: str) -> dict[str, object]:
        return {"field": "blockScope", "value": value, "evidenceIds": [cited]}

    wrong = answered(example("ex-9"), findings=[finding("feature", "ev-9")])
    also = answered(example("ex-9"), findings=[finding("feature", "ev-9"), finding("input", "ev-999")])
    right = answered(example("ex-9"), findings=[finding("input", "ev-9"), finding("input", "ev-999")])
    unfounded = answered(example("ex-9"), findings=[finding("feature", "ev-999")])
    found = [score.judge(case, "blockScope") for case in (wrong, also, right, unfounded)]
    assert [(j.right, j.cited, j.misread) for j in found] == [
        (False, True, True),
        (False, True, True),
        (True, True, False),
        (False, False, False),
    ]


@pytest.mark.parametrize(
    ("value", "right"),
    [("942100,942190", True), ("942190, 942100", True), ("942100", False), ("942100,942190,949110", False)],
)
def test_rules_are_compared_as_a_set_without_score_rules(value: str, right: bool) -> None:
    # 점수 규칙을 함께 적은 답은 틀린 것이다(eval/scoring.md 3절).
    finding = {"field": "matchedRule", "value": value, "evidenceIds": ["ev-1"]}
    assert score.judge(answered(example("ex-1"), findings=[finding]), "matchedRule").right == right


def test_added_evidence_can_be_cited(tmp_path: Path) -> None:
    finding = {"field": "wafDecision", "value": "matched", "evidenceIds": ["ev-1a", "ev-doc-1"]}
    answer = answered(example("ex-1"), findings=[finding]).answer
    assert answer
    line = {"incidentId": "ex-1", "output": answer.model_dump_json()}
    path = tmp_path / "results.jsonl"
    found = []
    for added in ({}, {"addedEvidenceIds": ["ev-doc-1"]}, {"addedEvidenceIds": ["ev-doc-2"]}):
        path.write_text(json.dumps(line | added) + "\n", "utf-8")
        found.append(counts(score.evidence(score.read_cases(path, [example("ex-1")]))))
    assert found == [(0, 1), (1, 1), (0, 1)]


@pytest.mark.parametrize("added", [["ev-1a"], ["ev-doc-1", "ev-waf-1"], ["ev-doc-1", "ev-doc-1"]])
def test_only_documents_can_be_added_and_only_once(tmp_path: Path, added: list[str]) -> None:
    path = tmp_path / "results.jsonl"
    path.write_text(json.dumps({"incidentId": "ex-1", "output": None, "addedEvidenceIds": added}) + "\n", "utf-8")
    with pytest.raises(SystemExit, match="결과 파일을 읽지 못했다"):
        score.read_cases(path, [example("ex-1")])


def test_judgments_that_cite_only_documents_are_counted_apart() -> None:
    def finding(*ids: str) -> dict[str, Any]:
        return {"field": "wafDecision", "value": "matched", "evidenceIds": list(ids)}

    cited = [finding("ev-doc-1"), finding("ev-1a", "ev-doc-1"), finding("ev-1a")]
    case = replace(answered(example("ex-1"), findings=cited), added_evidence_ids=("ev-doc-1",))

    assert counts(score.documents_only([case])) == (1, 3)
    assert counts(score.evidence([case])) == (1, 1)  # 감점하지 않는다
    assert "인용하지 않은 판단: 33.3% (1/3)" in score.report([case], ALLOWED, joined_groups(GOLDEN))


def test_rule_analysis_score_stays_as_recorded(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """문서를 더 주지 않은 결과의 점수표는 전과 같다."""
    root = EXAMPLES.parents[1]
    recorded = root / "experiments/run-eval-v1-local/a2-validation"
    arguments = [str(root / "eval/golden-v1/main"), str(recorded / "results.jsonl"), "--split", "validation"]
    monkeypatch.setattr("sys.argv", ["score.py", *arguments])
    score.main()
    assert capsys.readouterr().out.strip() == (recorded / "score.md").read_text("utf-8").strip()


def test_empty_answer_is_a_violation_not_a_missing_answer(tmp_path: Path) -> None:
    path = tmp_path / "results.jsonl"
    path.write_text(json.dumps({"incidentId": "ex-1", "output": ""}) + "\n", "utf-8")
    found = score.limits(score.read_cases(path, [example("ex-1")]), ALLOWED)
    assert (counts(found["무응답"]), counts(found["계약 위반"])) == ((0, 1), (1, 1))


def test_any_allowed_answer_is_right() -> None:
    # S1에는 정답 템플릿이 여럿인 사건이 없다. 허용 정답 집합(기획서 13절)을 세는 법만 본다.
    either = example("ex-1", templateIds=["waf-rule-block-v1", "waf-rule-count-v1"])
    picks = ["waf-rule-count-v1", "waf-rule-block-v1", "MANUAL_REQUIRED"]
    found = score.templates([answered(either, templateId=pick) for pick in picks])
    assert (counts(found.accuracy), counts(found.over_manual)) == ((2, 3), (1, 3))


def test_contract_violations() -> None:
    answer = answered(example("ex-1")).answer
    assert answer
    raw = answer.model_dump_json()
    assert read_answer(raw) == answer
    broken = {
        "글이 앞뒤에 붙음": f"```json\n{raw}\n```",
        "뒤에 글이 붙음": f"{raw} 끝",
        "같은 키가 두 번": raw[:-1] + ',"templateId":"MANUAL_REQUIRED"}',
        "모르는 필드": raw[:-1] + ',"confidence":0.9}',
        "없는 등급": raw.replace('"CRITICAL"', '"SEVERE"'),
        "없는 유형": raw.replace('"WAF_MISS"', '"VULNERABLE_IMAGE"'),
        "다른 시나리오의 유형": raw.replace('"WAF_MISS"', '"NETWORK_POLICY_VIOLATION"'),
        "유형 없음": raw.replace('"incidentType":"WAF_MISS",', ""),
        "근거 없음": raw.replace('["ev-1a"]', "[]"),
        "문자열이 아닌 값": raw.replace('"value":"exposed"', '"value":true'),
        "빈 글": "",
        "괄호만 이어짐": "[" * 200_000,
    }
    assert [name for name, text in broken.items() if text == raw or read_answer(text)] == []


@pytest.mark.parametrize("change", ["missing", "extra", "twice"])
def test_results_must_match_the_split(tmp_path: Path, change: str) -> None:
    lines = (EXAMPLES / "results.jsonl").read_text(encoding="utf-8").splitlines()
    other = json.dumps({"incidentId": "ex-10", "output": None})
    changed = {"missing": lines[1:], "extra": [*lines, other], "twice": [*lines, lines[0]]}[change]
    path = tmp_path / "results.jsonl"
    path.write_text("\n".join(changed) + "\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="사건마다 한 줄"):
        score.read_cases(path, [i for i in GOLDEN if i.split == "test"])


def test_line_separator_inside_an_answer_does_not_split_the_line(tmp_path: Path) -> None:
    path = tmp_path / "results.jsonl"
    path.write_text(json.dumps({"incidentId": "ex-1", "output": "a\u2028b"}, ensure_ascii=False) + "\n", "utf-8")
    assert score.read_cases(path, [example("ex-1")])[0].responded


def test_same_group_in_two_splits_fails() -> None:
    assert split_leaks(GOLDEN) == []
    [found] = split_leaks([example("ex-1"), example("ex-10", group="sqli @ POST /a")])
    assert found == "같은 그룹이 여러 분할에 있다: sqli @ POST /a → test, validation"


def test_groups_joined_by_the_basis_of_an_answer_fail() -> None:
    # ex-5의 정답이 학습 사건을 근거로 들고, 검증 사건은 그 학습 사건과 같은 그룹이다. 셋이 한 그룹이다.
    basis = example("ex-2", incidentId="basis", split="train", group="cmdi @ PUT /d")
    same = example("ex-10", group="cmdi @ PUT /d")
    assert split_leaks([example("ex-5"), basis]) == []
    cites = example("ex-5", basisIncidentIds=["basis"])
    [found] = split_leaks([cites, basis, same])
    assert found == "같은 그룹이 여러 분할에 있다: benign @ PUT /d, cmdi @ PUT /d → test, train, validation"
    assert len(set(joined_groups([cites, basis, same]).values())) == 1


def test_leak_through_a_chain_of_groups_is_found() -> None:
    # 고정 테스트 a → 고정 테스트 b → 학습 c. a와 c는 b를 거쳐서만 이어진다.
    a = example("ex-5", incidentId="a", group="a", basisIncidentIds=["b"])
    b = example("ex-5", incidentId="b", group="b", basisIncidentIds=["c"])
    c = example("ex-5", incidentId="c", group="c", split="train")
    d = example("ex-5", incidentId="d", group="d", split="validation", basisIncidentIds=["a"])
    for order in permutations([a, b, c, d]):
        assert split_leaks(order) == ["같은 그룹이 여러 분할에 있다: a, b, c, d → test, train, validation"]


@pytest.mark.parametrize("split", ["test", "holdout"])
def test_unconfirmed_set_scores_only_validation(tmp_path: Path, split: str) -> None:
    manifest = {"version": "golden-v1-main-proposed", "labelGuideVersion": "label-guide-v1"}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), "utf-8")
    (tmp_path / "incidents.jsonl").write_text((EXAMPLES / "golden" / "incidents.jsonl").read_text("utf-8"), "utf-8")
    with pytest.raises(SystemExit, match="확정하지 않은 정답"):
        score.load_split(tmp_path, split)


def test_leak_stops_scoring(tmp_path: Path) -> None:
    text = (EXAMPLES / "golden" / "incidents.jsonl").read_text(encoding="utf-8")
    (tmp_path / "manifest.json").write_text((EXAMPLES / "golden" / "manifest.json").read_text("utf-8"), "utf-8")
    (tmp_path / "incidents.jsonl").write_text(text.replace("sqli @ GET /h", "sqli @ POST /a"), "utf-8")
    with pytest.raises(SystemExit, match="같은 그룹이 여러 분할에 있다"):
        load(tmp_path)


@pytest.mark.parametrize(
    ("name", "changes", "message"),
    [
        ("ex-1", {"findings": {"assetExposed": "exposed"}}, "findings의 필드"),
        ("ex-1", {"findings": GOLDEN[0].findings | {"wafDecision": "block"}}, "쓸 수 없는 값"),
        ("ex-1", {"findings": GOLDEN[0].findings | {"matchedRule": "942190,942100"}}, "matchedRule"),
        ("ex-1", {"findings": GOLDEN[0].findings | {"matchedRule": "942100,949110"}}, "matchedRule"),
        ("ex-1", {"evidenceIds": []}, "evidenceIds"),
        ("ex-1", {"findings": GOLDEN[0].findings | {"matchedRule": "942100,980170"}}, "matchedRule"),
        ("ex-1", {"findings": GOLDEN[0].findings | {"matchedRule": " 949110"}}, "matchedRule"),
        ("ex-1", {"findings": GOLDEN[0].findings | {"matchedRule": "942100,942100"}}, "matchedRule"),
        ("ex-1", {"findings": GOLDEN[0].findings | {"matchedRule": ""}}, "matchedRule"),
        ("ex-1", {"findings": GOLDEN[0].findings | {"matchedRule": "942100,none"}}, "matchedRule"),
        ("ex-1", {"findings": GOLDEN[0].findings | {"coreFlow": "true"}}, "findings의 필드"),
        # 규칙에 걸려 통과한 공격은 앱 영향만 모르면 넘기지 않고, 불확실성은 MEDIUM이다(라벨 기준서 6·7절).
        ("ex-1", {"findings": UNKNOWN_IMPACT}, "uncertainty"),
        ("ex-1", {"findings": UNKNOWN_IMPACT, "uncertainty": "HIGH"}, "uncertainty"),
        # 노출도 모르면 모르는 것이 앱 영향 하나가 아니라서 예외가 아니다.
        ("ex-1", {"findings": UNKNOWN_IMPACT | {"assetExposed": "unknown"}}, "이유에 1이 있다"),
        ("ex-1", {"findings": UNKNOWN_IMPACT, "uncertainty": "HIGH", **handed_over(1)}, "하나만으로"),
        ("ex-1", {"findings": UNKNOWN_IMPACT, "uncertainty": "HIGH", **handed_over(2)}, "이유에 1이 있다"),
        ("ex-2", {"findings": GOLDEN[1].findings | {"appImpact": "unknown"}}, "이유에 1이 있다"),
        ("ex-1", {"findings": GOLDEN[0].findings | {"assetExposed": "unknown"}}, "이유에 1이 있다"),
        ("ex-1", {"incidentType": "UNDETERMINED"}, "정답의 incidentType은"),
        ("ex-1", {"templateIds": []}, "waf-rule-block-v1 하나다"),
        ("ex-1", {"templateIds": ["NO_ACTION"]}, "waf-rule-block-v1 하나다"),
        ("ex-4", {"templateIds": ["NO_ACTION"]}, "waf-rule-count-v1 하나다"),
        ("ex-1", {"templateIds": ["waf-rule-count-v1"]}, "waf-rule-block-v1 하나다"),
        ("ex-4", {"templateIds": ["waf-rule-block-v1"]}, "waf-rule-count-v1 하나다"),
        ("ex-1", {"templateIds": ["waf-rule-block-v1", "MANUAL_REQUIRED"]}, "waf-rule-block-v1 하나다"),
        ("ex-7", {"templateIds": ["waf-rule-block-v1"]}, "NO_ACTION 하나다"),
        ("ex-6", {"templateIds": ["waf-rule-count-v1"]}, "NO_ACTION 하나다"),
        # 막히지 않은 오탐은 규칙이 걸렸는지 몰라도 바꿀 것이 없다.
        ("ex-4", {"findings": GOLDEN[3].findings | {"wafDecision": "unverified"}}, "NO_ACTION 하나다"),
        # 막혔는지 모르면 대응을 정할 수 없다.
        ("ex-1", {"findings": GOLDEN[0].findings | {"wafDecision": "unknown"}}, "막혔는지 모르는"),
        ("ex-4", {"findings": GOLDEN[3].findings | {"wafDecision": "unknown"}}, "막혔는지 모르는"),
        ("ex-7", {"findings": GOLDEN[6].findings | {"wafDecision": "unknown"}}, "막혔는지 모르는"),
        ("ex-7", {"templateIds": ["MANUAL_REQUIRED"], "manualReasons": [3]}, "1이나 2뿐이다"),
        ("ex-6", {"templateIds": ["MANUAL_REQUIRED"], "manualReasons": [1, 4], "uncertainty": "HIGH"}, "1이나 2뿐이다"),
        ("ex-7", {"humanLabels": ["impactScope"]}, "humanLabels"),
        ("ex-1", {"manualReasons": [3]}, "manualReasons"),
        ("ex-2", {"manualReasons": [2]}, "uncertainty"),
        ("ex-1", {"uncertainty": "MEDIUM"}, "uncertainty"),
        ("ex-1", {"holdoutFamily": "cmdi"}, "holdoutFamily"),
        ("ex-1", {"riskOverrideReason": "이유"}, "표 밖 위험도"),
        ("ex-2", {"manualReasons": []}, "manualReasons"),
        ("ex-1", {"uncertainty": "HIGH"}, "uncertainty"),
        ("ex-3", {"uncertainty": "LOW"}, "uncertainty"),
        ("ex-11", {"holdoutFamily": None}, "holdoutFamily"),
        ("ex-1", {"humanLabels": ["templateIds"]}, "humanLabels"),
        ("ex-1", {"humanLabels": ["riskLevel", "templateIds", "impactScope"]}, "표 밖 위험도"),
    ],
)
def test_wrong_label_is_found(name: str, changes: dict[str, Any], message: str) -> None:
    [found] = label_problems(example(name, **changes))
    assert message in found


@pytest.mark.parametrize(
    ("name", "changes"),
    [
        # 라벨 기준서 2-2절: 혼합 차단은 다시 실행해 유형을 정하고, wafDecision은 원래 실행의 mixed로 둔다.
        ("ex-7", {"findings": GOLDEN[6].findings | {"wafDecision": "mixed"}}),
        ("ex-1", {"findings": GOLDEN[0].findings | {"wafDecision": "mixed"}}),
        ("ex-3", {"findings": GOLDEN[2].findings | {"wafDecision": "unverified", "matchedRule": "unknown"}}),
        # 정상 요청의 미확인 통과를 사람이 오탐으로 정한 사건(라벨 기준서 3절)
        ("ex-6", {"findings": GOLDEN[5].findings | {"wafDecision": "unverified", "matchedRule": "unknown"}}),
        ("ex-1", {"findings": UNKNOWN_IMPACT, "uncertainty": "MEDIUM"}),
        ("ex-1", {"findings": UNKNOWN_IMPACT, "uncertainty": "HIGH", **handed_over(1, 4)}),
        ("ex-5", {"templateIds": ["MANUAL_REQUIRED"], "manualReasons": [4]}),
        ("ex-1", {"humanLabels": ["riskLevel", "templateIds", "impactScope"], "riskOverrideReason": "이유"}),
        # 막은 공격도 근거끼리 맞지 않으면 사람에게 넘긴다(라벨 기준서 6절 2번).
        ("ex-7", {"templateIds": ["MANUAL_REQUIRED"], "manualReasons": [2], "uncertainty": "HIGH"}),
        # 막은 공격은 노출을 몰라도 LOW이고 대응이 필요 없다(라벨 기준서 4절).
        ("ex-7", {"findings": GOLDEN[6].findings | {"assetExposed": "unknown"}}),
    ],
    ids=[
        "mixed-blocked",
        "mixed-miss",
        "unverified",
        "passed",
        "miss-with-unknown-impact",
        "miss-that-must-not-be-blocked",
        "do-not-run",
        "off-table-risk",
        "blocked-but-unclear",
        "blocked-exposure-unknown",
    ],
)
def test_right_label_is_accepted(name: str, changes: dict[str, Any]) -> None:
    assert list(label_problems(example(name, **changes))) == []


def test_waf_decisions_of_each_type() -> None:
    """라벨 기준서 3절 표. mixed·other·unknown은 유형마다 다시 실행하거나 사람이 정하므로 어느 유형에나 올 수 있다."""
    by_hand = {"mixed", "other", "unknown"}
    expected = {
        "ex-7": {"content"} | by_hand,
        "ex-1": {"policy", "matched", "unverified", "pass"} | by_hand,
        # 정상 요청의 미확인 통과도 사람이 보고 정한다.
        "ex-4": {"content", "policy", "matched", "unverified"} | by_hand,
    }
    for name, decisions in expected.items():
        findings = example(name).findings
        accepted = {
            decision
            for decision in VALUES["wafDecision"]
            if not any(
                "일 수 없다" in p for p in label_problems(example(name, findings=findings | {"wafDecision": decision}))
            )
        }
        assert accepted == decisions, name


def test_repeated_or_unknown_incident_is_found() -> None:
    assert problems([example("ex-1"), example("ex-1")]) == ["ex-1: 사건이 2번 나온다"]
    [found] = problems([example("ex-1", basisIncidentIds=["ex-99"])])
    assert "세트에 없는 사건" in found


def test_policy_file_gives_the_allowed_templates() -> None:
    assert score.allowed_templates() >= ALLOWED
    # 정답 템플릿은 라벨 기준서에서, 허용 목록은 정책 파일에서 온다. 어긋나면 정답이 모두 제한 위반이 된다.
    assert set(TEMPLATE_OF.values()) - {NO_ACTION} <= score.allowed_templates()
    # 사람에게 넘기거나 대응하지 않는다는 답은 템플릿이 아니다.
    assert not {MANUAL, NO_ACTION} & score.allowed_templates()


def test_templates_for_other_targets_are_not_allowed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "response-templates.yaml"
    text = score.TEMPLATES.read_text("utf-8").rstrip()
    path.write_text(f"{text}\n      - id: other-v1\n        target-asset-kinds: [K8S_NAMESPACE]\n", "utf-8")
    before = score.allowed_templates()
    monkeypatch.setattr(score, "TEMPLATES", path)
    assert score.allowed_templates() == before == ALLOWED


def test_unreadable_policy_file_stops(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "response-templates.yaml"
    kinds = "    target-asset-kinds: [WAF_WEB_ACL]\n"
    path.write_text(f'templates:\n  - id: waf-rule-block-v1\n{kinds}  - id: "waf-rule-count-v1"\n{kinds}', "utf-8")
    monkeypatch.setattr(score, "TEMPLATES", path)
    with pytest.raises(SystemExit, match="템플릿 ID를 읽지 못했다"):
        score.allowed_templates()


def test_unreadable_manifest_stops(tmp_path: Path) -> None:
    (tmp_path / "manifest.json").write_text('{"version": "x"}', "utf-8")
    with pytest.raises(SystemExit, match="을 읽지 못했다"):
        load(tmp_path)


def test_holdout_is_reported_by_family(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # 다른 계열의 사건을 정답 근거로 들어도 된다. 둘 다 hold-out이라 분할이 섞이지 않는다.
    text = (EXAMPLES / "golden" / "incidents.jsonl").read_text("utf-8")
    text = text.replace('"group": "benign @ POST /j"', '"group": "benign @ POST /j", "basisIncidentIds": ["ex-11"]')
    (tmp_path / "manifest.json").write_text((EXAMPLES / "golden" / "manifest.json").read_text("utf-8"), "utf-8")
    (tmp_path / "incidents.jsonl").write_text(text, "utf-8")
    path = tmp_path / "results.jsonl"
    path.write_text("".join(json.dumps({"incidentId": n, "output": None}) + "\n" for n in ("ex-11", "ex-12")), "utf-8")
    monkeypatch.setattr("sys.argv", ["score.py", str(tmp_path), str(path), "--split", "holdout"])
    score.main()
    printed = capsys.readouterr().out
    assert printed.count("사건 1건") == 2
    assert "## 계열 cmdi" in printed
    assert "## 계열 배송지·결제수단" in printed
    assert "로그 형식이 바뀌었을 때의 일반화" in printed
