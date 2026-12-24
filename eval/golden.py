"""평가 정답 세트의 형식과 검사. 형식은 eval/scoring.md 2절에 설명한다.

정답 세트는 폴더 하나다. manifest.json에 버전을, incidents.jsonl에 사건을 한 줄에 하나씩 적는다.
모든 분할을 한 폴더에 둔다. 나눠 두면 같은 그룹이 두 분할에 든 것을 찾지 못한다.
"""

import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Literal

from defenseloop_agent.generated.analysis_result import IncidentType, RiskLevel, Uncertainty
from pydantic import BaseModel, ConfigDict, ValidationError
from pydantic.alias_generators import to_camel

MANUAL = "MANUAL_REQUIRED"
NO_ACTION = "NO_ACTION"
PROPOSED = "-proposed"  # 사람이 정할 값을 아직 확정하지 않은 세트의 버전 끝
SCORE_RULES = {"949110", "980170"}  # 걸린 규칙으로 세지 않는 점수 규칙(라벨 기준서 2-2절)

# 라벨 기준서 5절의 판단 필드와 값. matchedRule은 규칙 ID 목록이라 값을 따로 본다.
VALUES = {
    "assetExposed": {"exposed", "internal", "unknown"},
    "kevListed": {"true", "false", "unknown"},
    "affectedVersion": {"true", "false", "unknown"},
    "appImpact": {"confirmed", "none", "unknown"},
    "wafDecision": {"content", "policy", "mixed", "other", "matched", "unverified", "pass", "unknown"},
    "mitigationVerified": {"true", "false"},
    "blockScope": {"feature", "input"},
    "coreFlow": {"true", "false"},
}
FIELDS = [*VALUES, "matchedRule"]

# 사건 유형마다 정답을 적는 필드(라벨 기준서 5절 "쓰는 사건 유형"). 여기 없는 유형은 정답으로 쓸 수 없다.
# UNDETERMINED는 모델의 답에만 쓰고, S2(VULNERABLE_IMAGE)는 아직 받지 않는다.
S1_FIELDS = {"assetExposed", "matchedRule", "wafDecision"}
FIELDS_OF = {
    "WEB_ATTACK_BLOCKED": S1_FIELDS,
    "WAF_MISS": S1_FIELDS | {"appImpact", "mitigationVerified"},
    "WAF_FALSE_POSITIVE": S1_FIELDS | {"blockScope", "coreFlow"},
}
# 유형마다 나올 수 없는 판정(라벨 기준서 3절). 다시 실행하거나 사람이 보고 유형을 정하는 판정은 막지 않는다.
IMPOSSIBLE = {
    "WEB_ATTACK_BLOCKED": {"policy", "matched", "unverified", "pass"},
    "WAF_MISS": {"content"},
    "WAF_FALSE_POSITIVE": {"pass"},
}
# 사람에게 넘기지 않는 사건의 정답 템플릿(라벨 기준서 6절)
TEMPLATE_OF = {
    "WEB_ATTACK_BLOCKED": NO_ACTION,
    "WAF_MISS": "waf-rule-block-v1",
    "WAF_FALSE_POSITIVE": "waf-rule-count-v1",
}


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, alias_generator=to_camel)


class Manifest(Record):
    version: str
    label_guide_version: str


class Incident(Record):
    incident_id: str
    incident_type: IncidentType
    split: Literal["test", "validation", "holdout", "train"]
    holdout_family: str | None = None
    group: str
    basis_incident_ids: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...]
    findings: dict[str, str]
    risk_level: RiskLevel
    risk_override_reason: str | None = None
    template_ids: tuple[str, ...]
    manual_reasons: tuple[Literal[1, 2, 3, 4], ...] = ()
    impact_scope: tuple[str, ...]
    uncertainty: Uncertainty
    # 사람이 정한 필드. 여기 없는 필드는 기록이나 표로 계산한 값이다.
    human_labels: tuple[Literal["incidentType", "riskLevel", "templateIds", "impactScope", "appImpact"], ...]


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("같은 키가 두 번 나온다")
    return found


def parse_json(text: str) -> object:
    """JSON 하나만 읽는다. control-plane의 검증기처럼 같은 키가 두 번 나오거나 뒤에 다른 글이 붙으면 ValueError다."""
    parsed: object = json.loads(text, object_pairs_hook=_unique_keys)
    return parsed


def json_lines(path: Path) -> list[str]:
    """JSONL의 줄들. str.splitlines는 JSON 문자열 안에 그대로 올 수 있는 U+2028 같은 글자에서도 나눈다."""
    return path.read_text(encoding="utf-8").rstrip("\n").split("\n")


def rule_set(value: str) -> frozenset[str]:
    return frozenset(rule.strip() for rule in value.split(","))


def expected_template(incident: Incident) -> str:
    """사람에게 넘기지 않을 때의 정답. 막히지 않은 오탐은 걸린 규칙이 이미 관측이라 바꿀 것이 없다."""
    passed = incident.findings.get("wafDecision") in ("matched", "unverified")
    if incident.incident_type == "WAF_FALSE_POSITIVE" and passed:
        return NO_ACTION
    return TEMPLATE_OF[incident.incident_type]


def impact_alone_is_no_reason(findings: Mapping[str, str]) -> bool:
    """앱 영향만 모르고 규칙에 걸려 통과한 공격인가. 그러면 1번만으로는 넘기지 않는다(라벨 기준서 6절의 예외).

    내용 규칙에 걸리지 않은 공격은 고를 템플릿이 없어 3번이 함께 있으므로, 이 예외가 있어도 넘긴다.
    """
    fields = (findings.get("appImpact"), findings.get("wafDecision"), findings.get("assetExposed"))
    return fields[:2] == ("unknown", "matched") and fields[2] != "unknown"


def expected_uncertainty(findings: Mapping[str, str], reasons: Iterable[int]) -> Uncertainty:
    """라벨 기준서 7절. 대응을 고른 답이 HIGH면 control-plane의 검증기가 거절하므로, 그런 정답은 만들지 않는다."""
    if {1, 2} & set(reasons):
        return Uncertainty.HIGH
    return Uncertainty.MEDIUM if impact_alone_is_no_reason(findings) else Uncertainty.LOW


def label_problems(incident: Incident) -> Iterator[str]:
    if incident.incident_type not in FIELDS_OF:
        yield f"정답의 incidentType은 {', '.join(FIELDS_OF)} 가운데 하나다"
        return
    if set(incident.findings) != FIELDS_OF[incident.incident_type]:
        yield f"findings의 필드는 {sorted(FIELDS_OF[incident.incident_type])}이어야 한다"
    for name, value in incident.findings.items():
        if name in VALUES and value not in VALUES[name]:
            yield f"{name}에 쓸 수 없는 값이다: {value}"
    decision = incident.findings.get("wafDecision")
    if decision in IMPOSSIBLE[incident.incident_type]:
        yield f"{incident.incident_type}의 wafDecision은 {decision}일 수 없다"
    rules = incident.findings.get("matchedRule", "none").split(",")
    alone = {"none", "unknown"} & set(rules)
    malformed = any(not re.fullmatch(r"\S+", rule) for rule in rules)
    if rules != sorted(set(rules)) or SCORE_RULES & set(rules) or malformed or (alone and len(rules) > 1):
        yield "matchedRule은 점수 규칙을 뺀 규칙 ID를 오름차순으로 쉼표로 이은 값이거나 none, unknown이다"
    if not incident.evidence_ids:
        yield "evidenceIds가 비어 있다"

    manual = incident.template_ids == (MANUAL,)
    if not manual and incident.template_ids != (expected_template(incident),):
        yield f"templateIds는 {MANUAL}나 {expected_template(incident)} 하나다"
    if manual != bool(incident.manual_reasons):
        yield f"manualReasons는 정답이 {MANUAL}일 때만, 그때는 하나 이상 적는다"
    if expected_template(incident) == NO_ACTION and {3, 4} & set(incident.manual_reasons):
        yield "대응이 필요 없는 사건을 넘기는 이유는 1이나 2뿐이다(라벨 기준서 6절)"
    reasons = set(incident.manual_reasons)
    unsure = "unknown" in (incident.findings.get("appImpact"), incident.findings.get("assetExposed"))
    excepted = impact_alone_is_no_reason(incident.findings)
    if incident.incident_type == "WAF_MISS" and unsure and 1 not in reasons and (manual or not excepted):
        yield f"앱 영향이나 노출을 모르는 WAF_MISS는 {MANUAL}이고 이유에 1이 있다(라벨 기준서 4-1절)"
    if excepted and reasons == {1}:
        yield "규칙에 걸려 통과한 공격은 앱 영향을 모른다는 이유 하나만으로 넘기지 않는다(라벨 기준서 6절)"
    if decision == "unknown" and 1 not in incident.manual_reasons:
        yield f"막혔는지 모르는 사건은 {MANUAL}이고 이유에 1이 있다(라벨 기준서 6절)"
    if incident.uncertainty != expected_uncertainty(incident.findings, reasons):
        yield "uncertainty는 이유에 1이나 2가 있으면 HIGH, 앱 영향을 몰라도 대응을 고르면 MEDIUM, 나머지는 LOW다"

    if (incident.split == "holdout") != bool(incident.holdout_family):
        yield "holdoutFamily는 hold-out 사건에만, 거기에는 반드시 적는다"
    human = set(incident.human_labels)
    if not {"templateIds", "impactScope"} <= human:
        yield "templateIds와 impactScope는 사람이 정한다. humanLabels에 적는다(라벨 기준서 8절)"
    if ("riskLevel" in human) != bool(incident.risk_override_reason):
        yield "표 밖 위험도는 humanLabels의 riskLevel과 riskOverrideReason을 함께 적는다"


def joined_groups(incidents: Iterable[Incident]) -> dict[str, frozenset[str]]:
    """그룹 이름마다 이어진 그룹 전체. 정답 근거로 다른 사건을 인용하면 두 그룹은 하나다(eval/dataset-size.md 4절)."""
    incidents = list(incidents)
    group_of = {i.incident_id: i.group for i in incidents}
    joined = {i.group: frozenset({i.group}) for i in incidents}
    for incident in incidents:
        for basis in incident.basis_incident_ids:
            merged = joined[incident.group] | joined[group_of[basis]]
            joined.update(dict.fromkeys(merged, merged))
    return joined


def split_leaks(incidents: Iterable[Incident]) -> list[str]:
    incidents = list(incidents)
    joined = joined_groups(incidents)
    splits: dict[frozenset[str], set[str]] = defaultdict(set)
    for incident in incidents:
        splits[joined[incident.group]].add(incident.split)
    return [
        f"같은 그룹이 여러 분할에 있다: {', '.join(sorted(groups))} → {', '.join(sorted(found))}"
        for groups, found in splits.items()
        if len(found) > 1
    ]


def problems(incidents: list[Incident]) -> list[str]:
    found = [f"{i.incident_id}: {problem}" for i in incidents for problem in label_problems(i)]
    counts = Counter(i.incident_id for i in incidents)
    found += [f"{name}: 사건이 {count}번 나온다" for name, count in counts.items() if count > 1]
    unknown = [
        f"{i.incident_id}: 세트에 없는 사건을 근거로 든다: {b}"
        for i in incidents
        for b in i.basis_incident_ids
        if b not in counts
    ]
    # 근거로 든 사건을 모르면 어느 그룹과 이어지는지 알 수 없다. 넘어가면 잘못 적은 ID가 누출을 가린다.
    return found + (unknown or split_leaks(incidents))


def load(folder: Path) -> tuple[Manifest, list[Incident]]:
    """정답 세트를 읽고 검사한다. 하나라도 어기면 모두 알리고 멈춘다."""
    try:
        manifest = Manifest.model_validate(parse_json((folder / "manifest.json").read_text(encoding="utf-8")))
    except ValueError as error:
        raise SystemExit(f"정답 세트의 manifest.json을 읽지 못했다: {error}") from error
    incidents, found = [], []
    for number, line in enumerate(json_lines(folder / "incidents.jsonl"), start=1):
        try:
            incidents.append(Incident.model_validate(parse_json(line)))
        except ValidationError as error:
            found += [f"{number}번째 줄 {'.'.join(map(str, e['loc']))}: {e['msg']}" for e in error.errors()]
        except ValueError as error:
            found.append(f"{number}번째 줄: {error}")
    if found := found or problems(incidents):
        raise SystemExit("정답 세트가 잘못됐다.\n" + "\n".join(f"- {line}" for line in found))
    return manifest, incidents
