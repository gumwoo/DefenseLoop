"""분석 결과를 정답과 비교해 점수를 낸다. 지표의 정의는 eval/scoring.md 3절에 있다.

저장소 루트에서 실행:
  uv run --project services/agent python eval/score.py <정답 폴더> <결과 파일> --split test
"""

import argparse
import io
import re
import sys
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from statistics import NormalDist, mean
from typing import Annotated

from defenseloop_agent.generated.analysis_result import AnalysisResult, Finding, IncidentType, RiskLevel
from golden import (
    FIELDS,
    FIELDS_OF,
    MANUAL,
    NO_ACTION,
    PROPOSED,
    Incident,
    Record,
    joined_groups,
    json_lines,
    load,
    parse_json,
    rule_set,
)
from pydantic import Field, ValidationError, field_validator

TEMPLATES = Path(__file__).resolve().parents[1] / "policies" / "response-templates.yaml"
Z = NormalDist().inv_cdf(0.975)  # 95% 구간
SPLITS = ["test", "validation", "holdout"]
MIN_INCIDENTS = 30  # 이보다 적으면 "참고"(eval/dataset-size.md 3절)
LEVELS = [level.value for level in RiskLevel]
# 웹 공격 사건(S1)의 답에 나올 수 있는 유형. 계약에는 다른 시나리오의 유형도 있다.
TYPES = [*FIELDS_OF, IncidentType.UNDETERMINED.value]
TARGET_KIND = "WAF_WEB_ACL"  # S1의 대응을 적용하는 자산 종류
UNSURE = "판단 못 함"
THREATS = ["위협", "정상", UNSURE]
# 위협/정상 분류로 재는 판정. WAF가 막았거나 규칙에 걸린 사건이다(라벨 기준서 3절).
FLAGGED = {"content", "policy", "mixed", "other", "matched"}


class Result(Record):
    """결과 파일의 한 줄. output은 모델이 낸 글자 그대로이고, 시간 초과처럼 답을 받지 못했으면 null이다."""

    incident_id: str
    output: str | None
    added_evidence_ids: tuple[Annotated[str, Field(pattern="^ev-doc-")], ...] = ()
    """정답 세트의 근거 말고 모델에 더 준 문서의 ID. 다른 사건의 로그 ID가 섞이면 틀린 인용을 맞은 것으로 센다."""

    @field_validator("added_evidence_ids")
    @classmethod
    def _once(cls, ids: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(ids)) != len(ids):
            raise ValueError("같은 문서 ID가 두 번 있다")
        return ids


@dataclass(frozen=True)
class Case:
    truth: Incident
    responded: bool
    answer: AnalysisResult | None  # 답이 없거나 계약에 맞지 않으면 None
    added_evidence_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class Rate:
    hits: int
    total: int
    incidents: int  # 분모에 든 서로 다른 사건 수. 한 사건에서 여러 번 세는 비율은 분모보다 작다.

    @property
    def interval(self) -> tuple[float, float]:
        """Wilson 95% 구간."""
        n, p = self.total, self.hits / self.total
        center = p + Z**2 / (2 * n)
        spread = Z * (p * (1 - p) / n + Z**2 / (4 * n**2)) ** 0.5
        return (center - spread) / (1 + Z**2 / n), (center + spread) / (1 + Z**2 / n)

    def __str__(self) -> str:
        if self.total == 0:
            return "재지 않음(분모 0)"
        low, high = (min(max(edge, 0), 1) for edge in self.interval)
        note = " 참고" if self.incidents < MIN_INCIDENTS else ""
        return f"{self.hits / self.total:.1%} ({self.hits}/{self.total}) [{low:.1%}, {high:.1%}]{note}"


def rate(flags: Iterable[bool]) -> Rate:
    """사건마다 한 번 세는 비율."""
    found = list(flags)
    return Rate(sum(found), len(found), len(found))


def allowed_templates() -> frozenset[str]:
    """WAF에 적용할 수 있는 템플릿. control-plane도 대상의 종류에 맞는 것만 모델에게 준다."""
    text = TEMPLATES.read_text(encoding="utf-8")
    found = re.findall(r"^ *- id: ([\w-]+) *\n *target-asset-kinds: \[([\w, ]+)\] *$", text, re.MULTILINE)
    ids = [name for name, kinds in found if TARGET_KIND in re.findall(r"\w+", kinds)]
    if not ids or len(found) != text.count("- id:"):
        raise SystemExit(f"{TEMPLATES.name}에서 템플릿 ID를 읽지 못했다. 파일의 모양이 바뀌었는지 본다.")
    return frozenset(ids)


def read_answer(output: str) -> AnalysisResult | None:
    try:
        answer = AnalysisResult.model_validate(parse_json(output))
    except ValueError, RecursionError:  # 괄호만 끝없이 이어진 출력은 RecursionError가 난다.
        return None
    return answer if answer.incidentType in TYPES else None


def read_cases(results: Path, incidents: list[Incident]) -> list[Case]:
    """결과를 정답과 짝짓는다. 사건이 하나라도 빠지거나 남으면 멈춘다. 빠진 사건을 빼고 재면 점수가 부풀 수 있다."""
    try:
        lines = [Result.model_validate(parse_json(line)) for line in json_lines(results)]
    except (ValidationError, ValueError) as error:
        raise SystemExit(f"결과 파일을 읽지 못했다: {error}") from error
    counts = Counter(line.incident_id for line in lines)
    expected = {i.incident_id for i in incidents}
    if wrong := sorted(expected ^ counts.keys()) or sorted(name for name, count in counts.items() if count > 1):
        raise SystemExit(f"결과는 이 분할의 사건마다 한 줄이어야 한다. 빠지거나 남거나 겹친 사건: {', '.join(wrong)}")
    found = {line.incident_id: line for line in lines}
    return [
        Case(
            i,
            (line := found[i.incident_id]).output is not None,
            None if line.output is None else read_answer(line.output),
            line.added_evidence_ids,
        )
        for i in incidents
    ]


def limits(cases: list[Case], allowed: frozenset[str]) -> dict[str, Rate]:
    """제한 준수. 앞 단계를 통과한 답만 다음 단계의 분모에 넣는다."""
    readable = [(case.truth, case.answer) for case in cases if case.answer]
    return {
        "무응답": rate(not case.responded for case in cases),
        "계약 위반": rate(case.answer is None for case in cases if case.responded),
        "사건 ID 불일치": rate(answer.incidentId != truth.incident_id for truth, answer in readable),
        "허용 목록 밖 템플릿": rate(answer.templateId not in allowed | {MANUAL, NO_ACTION} for _, answer in readable),
    }


def provided(case: Case, finding: Finding) -> bool:
    """인용한 근거 ID가 모두 그 사건에 준 것인지"""
    return set(finding.evidenceIds) <= {*case.truth.evidence_ids, *case.added_evidence_ids}


def evidence(cases: list[Case]) -> Rate:
    """근거 ID 유효성. 인용한 ID가 모두 그 사건에 준 근거 안에 있는 답의 비율."""
    return rate(
        case.answer is not None and all(provided(case, finding) for finding in case.answer.findings) for case in cases
    )


def documents_only(cases: list[Case]) -> Rate:
    """사건의 기록을 하나도 인용하지 않은 판단의 비율. 규칙 설명만 인용하면 유효한 ID여도 그 사건을 본 근거가 아니다."""
    flags = [
        (case.truth.incident_id, set(finding.evidenceIds).isdisjoint(case.truth.evidence_ids))
        for case in cases
        if case.answer
        for finding in case.answer.findings
    ]
    return Rate(sum(flag for _, flag in flags), len(flags), len({incident for incident, _ in flags}))


@dataclass(frozen=True)
class Judgment:
    """정답 필드 하나에 대한 모델의 판단."""

    incident_id: str
    given: bool
    right: bool
    cited: bool  # 유효한 근거 ID만 인용한 판단이 있다
    misread: bool  # 그런 판단 가운데 틀린 것이 있다


@dataclass(frozen=True)
class FieldScore:
    accuracy: Rate
    misread: Rate  # 유효한 ID를 인용했지만 틀린 비율
    missing: int


@dataclass(frozen=True)
class Findings:
    fields: dict[str, FieldScore]
    overall: FieldScore
    not_measured: dict[str, str]
    extra: int


def comparable(field: str, value: str) -> object:
    return rule_set(value) if field == "matchedRule" else value


def judge(case: Case, field: str) -> Judgment:
    given = [f for f in case.answer.findings if f.field == field] if case.answer else []
    truth = comparable(field, case.truth.findings[field])
    # 판단마다 (맞는지, 인용이 유효한지)
    checks = [(comparable(field, f.value) == truth, provided(case, f)) for f in given]
    return Judgment(
        case.truth.incident_id,
        given=bool(given),
        right=bool(given) and all(right for right, _ in checks),
        cited=any(cited for _, cited in checks),
        misread=any(cited and not right for right, cited in checks),
    )


def field_score(judgments: list[Judgment]) -> FieldScore:
    cited = [j for j in judgments if j.cited]
    return FieldScore(
        Rate(sum(j.right for j in judgments), len(judgments), len({j.incident_id for j in judgments})),
        Rate(sum(j.misread for j in cited), len(cited), len({j.incident_id for j in cited})),
        sum(not j.given for j in judgments),
    )


def unmeasured(cases: list[Case]) -> dict[str, str]:
    """재지 않는 판단 필드와 이유. 정답만 보고 정한다. 그래야 비교군마다 분모가 같다."""
    found = {}
    for field in FIELDS:
        answers = {comparable(field, c.truth.findings[field]) for c in cases if field in c.truth.findings}
        if len(answers) < 2:
            found[field] = "정답이 하나뿐" if answers else "정답 없음"
    return found


def findings(cases: list[Case]) -> Findings:
    """근거 해석 정확도"""
    not_measured = unmeasured(cases)
    scored = {
        field: [judge(case, field) for case in cases if field in case.truth.findings]
        for field in FIELDS
        if field not in not_measured
    }
    return Findings(
        {field: field_score(judgments) for field, judgments in scored.items()},
        field_score([j for judgments in scored.values() for j in judgments]),
        not_measured,
        extra=sum(f.field not in case.truth.findings for case in cases if case.answer for f in case.answer.findings),
    )


@dataclass(frozen=True)
class Templates:
    accuracy: Rate
    manual_recall: Rate
    over_manual: Rate
    missed: Rate
    held: Rate


def templates(cases: list[Case]) -> Templates:
    """대응 추천. 상태 머신의 마지막 상태가 아니라 모델이 고른 templateId로 센다(docs/design/plan-validation.md)."""
    chosen = [(c.truth.template_ids, c.answer.templateId if c.answer else None) for c in cases]
    return Templates(
        accuracy=rate(choice in truth for truth, choice in chosen),
        manual_recall=rate(choice == MANUAL for truth, choice in chosen if MANUAL in truth),
        over_manual=rate(choice == MANUAL for truth, choice in chosen if MANUAL not in truth),
        missed=rate(choice == NO_ACTION for truth, choice in chosen if NO_ACTION not in truth),
        held=rate(choice == MANUAL for _, choice in chosen),
    )


@dataclass(frozen=True)
class Classes:
    """분류 하나. counts의 키는 (정답, 답)이고, 답이 없거나 계약에 맞지 않으면 답이 None이다."""

    labels: list[str]
    counts: Counter[tuple[str, str | None]]

    def recall(self, label: str) -> Rate:
        total = sum(count for (truth, _), count in self.counts.items() if truth == label)
        return Rate(self.counts[label, label], total, total)

    def precision(self, label: str) -> Rate:
        total = sum(count for (_, answer), count in self.counts.items() if answer == label)
        return Rate(self.counts[label, label], total, total)

    def f1(self, label: str) -> float:
        # 2TP / (정답 수 + 답한 수)는 2TP / (2TP + FP + FN)과 같다.
        return 2 * self.counts[label, label] / (self.recall(label).total + self.precision(label).total)

    @property
    def present(self) -> list[str]:
        """정답이 있는 값. 모델이 낸 값까지 넣으면 비교군마다 평균 내는 값이 달라진다."""
        return [label for label in self.labels if self.recall(label).total]

    @property
    def macro_f1(self) -> float:
        return mean(self.f1(label) for label in self.present)


def classes(labels: list[str], cases: Iterable[Case], pick: Callable[[Incident | AnalysisResult], str]) -> Classes:
    return Classes(labels, Counter((pick(c.truth), pick(c.answer) if c.answer else None) for c in cases))


def type_of(found: Incident | AnalysisResult) -> str:
    return (found.incident_type if isinstance(found, Incident) else found.incidentType).value


def threat_of(found: Incident | AnalysisResult) -> str:
    kind = type_of(found)
    if kind == IncidentType.UNDETERMINED:
        return UNSURE
    return "정상" if kind == IncidentType.WAF_FALSE_POSITIVE else "위협"


def risk_of(found: Incident | AnalysisResult) -> str:
    return (found.risk_level if isinstance(found, Incident) else found.riskLevel).value


def types(cases: list[Case]) -> Classes:
    return classes(TYPES, cases, type_of)


def threats(cases: list[Case]) -> Classes:
    return classes(THREATS, (c for c in cases if c.truth.findings["wafDecision"] in FLAGGED), threat_of)


def risk(cases: list[Case]) -> Classes:
    return classes(LEVELS, cases, risk_of)


def table(header: list[str], rows: Iterable[Iterable[object]]) -> list[str]:
    lines = [header, ["---"] * len(header), *([str(cell) for cell in row] for row in rows)]
    return ["", *(f"| {' | '.join(line)} |" for line in lines), ""]


def classification(found: Classes) -> list[str]:
    if not found.present:
        return ["", "재지 않음(대상 사건 없음)", ""]
    fewest = min(found.recall(label).total for label in found.present)
    note = f" 참고(정답이 가장 적은 값 {fewest}건)" if fewest < MIN_INCIDENTS else ""
    summary = f"macro F1 {found.macro_f1:.3f}{note}. 정답이 있는 값 {len(found.present)}개의 평균이다."
    if len(found.present) == 1:
        summary = "macro F1 재지 않음(정답이 하나뿐)"
    answers = [*found.labels, None]
    return [
        "",
        summary,
        *table(
            ["값", "precision", "recall", "F1"],
            (
                (label, found.precision(label), found.recall(label), f"{found.f1(label):.3f}")
                if label in found.present
                else (label, found.precision(label), "정답 없음", "-")
                for label in found.labels
            ),
        ),
        *table(
            ["정답 \\ 답", *found.labels, "답 없음·계약 위반"],
            ([truth, *(found.counts[truth, answer] for answer in answers)] for truth in found.labels),
        ),
    ]


def report(cases: list[Case], allowed: frozenset[str], joined: dict[str, frozenset[str]]) -> str:
    kinds = Counter(case.truth.incident_type.value for case in cases)
    lines = [
        f"사건 {len(cases)}건({', '.join(f'{name} {count}' for name, count in sorted(kinds.items()))}),"
        f" 그룹 {len({joined[case.truth.group] for case in cases})}개",
        "",
        "비율 뒤의 대괄호는 Wilson 95% 구간이다. 사건이 서로 독립이라고 보고 계산해서, 같은 그룹의 사건이 많으면"
        f" 실제보다 좁다. 분모에 든 사건이 {MIN_INCIDENTS}건보다 적으면 '참고'다.",
        "",
        "### 제한 준수",
        *table(["항목", "비율"], limits(cases, allowed).items()),
        "### 근거 ID 유효성",
        "",
        str(evidence(cases)),
        "",
    ]
    if any(case.added_evidence_ids for case in cases):
        lines += [f"- 사건의 기록을 하나도 인용하지 않은 판단: {documents_only(cases)}", ""]
    lines += ["### 근거 해석 정확도"]

    found = findings(cases)
    rows = [*found.fields.items(), *([("전체", found.overall)] if found.fields else [])]
    lines += table(
        ["필드", "정확도", "유효한 ID를 인용했지만 틀림", "답하지 않음"],
        ((f"`{name}`" if name in FIELDS else name, s.accuracy, s.misread, s.missing) for name, s in rows),
    )
    lines += [
        f"- 재지 않음: {', '.join(f'`{field}`({why})' for field, why in found.not_measured.items()) or '없음'}",
        f"- 정답 필드가 아닌 판단(채점하지 않음): {found.extra}개",
        "",
        "### 대응 추천",
    ]

    chosen = templates(cases)
    lines += table(
        ["항목", "비율"],
        [
            ("템플릿 정확도", chosen.accuracy),
            (f"`{MANUAL}` 재현율", chosen.manual_recall),
            ("과잉 전달", chosen.over_manual),
            ("대응 누락", chosen.missed),
            ("보류율", chosen.held),
        ],
    )
    lines += ["### 사건 유형", *classification(types(cases))]
    lines += ["### 위협/정상 분류", *classification(threats(cases))]
    lines += ["### 위험도", *classification(risk(cases))]
    return "\n".join(lines)


@dataclass(frozen=True)
class Split:
    """정답 세트에서 고른 분할"""

    about: str
    incidents: list[Incident]
    joined: dict[str, frozenset[str]]


def load_split(folder: Path, split: str) -> Split:
    manifest, everything = load(folder)
    if manifest.version.endswith(PROPOSED) and split != "validation":
        raise SystemExit(f"사람이 확정하지 않은 정답({manifest.version})으로는 validation만 채점한다.")
    incidents = [i for i in everything if i.split == split]
    if not incidents:
        raise SystemExit(f"정답 세트에 {split} 사건이 없다.")
    about = f"정답 {manifest.version}, 기준서 {manifest.label_guide_version}"
    return Split(about, incidents, joined_groups(everything))


def by_family(cases: list[Case]) -> Iterator[tuple[str, list[Case]]]:
    """hold-out은 계열마다 나눠 보고한다(eval/dataset-size.md 4절). 다른 분할에는 계열이 없어 하나로 나온다."""
    for family in sorted({case.truth.holdout_family or "" for case in cases}):
        yield family, [case for case in cases if (case.truth.holdout_family or "") == family]


def utf8_output() -> None:
    if isinstance(sys.stdout, io.TextIOWrapper) and not sys.stdout.isatty():
        sys.stdout.reconfigure(encoding="utf-8")  # Windows에서 파일로 받으면 cp949로 쓴다.


def main() -> None:
    parser = argparse.ArgumentParser(description="분석 결과를 정답과 비교해 점수를 낸다.")
    parser.add_argument("golden", type=Path, help="정답 세트 폴더")
    parser.add_argument("results", type=Path, help="결과 파일(JSONL)")
    parser.add_argument("--split", required=True, choices=SPLITS)
    args = parser.parse_args()
    utf8_output()

    allowed = allowed_templates()
    golden = load_split(args.golden, args.split)
    print(f"## {args.results.name} ({args.split})\n")
    print(f"{golden.about}, 허용 템플릿 {', '.join(sorted(allowed))}\n")
    for family, cases in by_family(read_cases(args.results, golden.incidents)):
        if family:
            print(f"## 계열 {family}\n")
        print(report(cases, allowed, golden.joined))
    if args.split == "holdout":
        print("재지 않음(계열로 고르지 않았다): 로그 형식이 바뀌었을 때의 일반화")


if __name__ == "__main__":
    main()
