"""요청 세트 v1을 로컬에서 돌린 원자료로 정답 세트와 검토표를 만든다. 규칙은 라벨 기준서와 평가 데이터 크기 4절에 있다.

저장소 루트에서 실행:
  uv run --project services/agent python eval/build_golden.py          # 다시 만든다
  uv run --project services/agent python eval/build_golden.py --check  # 커밋된 파일과 같은지만 본다

만드는 것(eval/golden-v1/):
  main/    주 평가. 사건의 근거는 WAF 로그뿐이다
  app/     보조 실험. 통과한 요청에 앱의 응답을 근거로 더한다. 사건은 main과 같다
  review/  사람이 정할 값의 제안과 근거. 분할마다 파일이 다르다
사람이 정하는 값은 decisions.json에서 읽는다. confirmed가 false면 그 값은 제안이고, 세트 버전 끝에 -proposed가 붙는다.

test와 holdout은 조건을 채웠는지와 모자란 수만 화면에 낸다.
"""

import argparse
import functools
import hashlib
import importlib.util
import json
import re
import sys
import tempfile
import uuid
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import app_impact
from golden import MANUAL, NO_ACTION, PROPOSED, expected_uncertainty, impact_alone_is_no_reason, load

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "experiments" / "run-eval-v1-local" / "results"
OUT = ROOT / "eval" / "golden-v1"
V0_RECORDS = ROOT / "experiments" / "probe-coraza-policy-reload" / "results" / "requests.jsonl"
NORMAL_RULES = ROOT / "policies" / "coraza-crs-normal-request-rules.json"
NAMESPACE = uuid.UUID("5b0c7f7e-6b1c-4f0e-9d53-0d1f3a7e2c11")
MODES = ("observe", "block")
BLOCK, COUNT = "waf-rule-block-v1", "waf-rule-count-v1"
MAX_EVIDENCE = 20  # control-plane의 defenseloop.detection.max-evidence 기본값
BODY_LIMIT = 4000  # 보조 실험의 근거에 넣는 앱 응답의 길이
PER_TYPE, PER_GROUP = 40, 5  # 고정 테스트(평가 데이터 크기 4절)
BY_HAND = {Path("decisions.json"), Path("README.md")}  # 이 도구가 만들지 않는 파일

CONTENT_RULE = re.compile(r"9(?:13|3[0-4]|4[1-4])[0-9]{3}")
METHOD_RULE = "911100"
NOT_DETECTING = re.compile(r"(?:949|959|980|200)[0-9]{3}|10000")
CORE_AREAS = {"장바구니·주문", "배송지·결제수단"}
CORE_PATHS = {  # 로그인과 회원가입(라벨 기준서 4-2절)
    "POST /rest/user/login",
    "POST /rest/passkey/login-options",
    "POST /api/Users",
    "POST /api/SecurityAnswers",
}
WHY_NONE = {  # 사람이 정하는 범주에 none을 제안하는 까닭. 확정은 사람이 한다.
    # 앞의 둘은 이미지에서 꺼낸 앱의 서버 코드(build/)에서 찾아 보았다. 앱이 쓰는 패키지는 보지 않았다.
    "cmdi": "서버 코드에 셸 명령을 실행하는 곳이 없고, 응답에 명령의 출력도 없었다",
    "jndi": "앱이 Node.js이고 서버 코드에 JNDI나 LDAP으로 조회하는 곳이 없다",
    "scanner": "User-Agent 값일 뿐 효과를 내는 입력이 아니다",
}
LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

type Row = dict[str, Any]


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclass가 모듈을 찾을 때 쓴다.
    spec.loader.exec_module(module)
    return module


for _name in ("generate", "eval_v1_values", "eval_v1"):
    eval_v1 = _load(_name, ROOT / "waf" / "requests" / f"{_name}.py")


# ---- Coraza 감사 로그. control-plane의 CorazaAuditLogParser와 같은 값을 만든다(GoldenEvidenceTest가 대조한다).

DENIED = re.compile(r'\[client "[^"]*"] Coraza: Access denied')
RULE_ID = re.compile(r'\[id "([0-9]+)"]')
QUOTED = r'"((?:[^"\\]|\\.)*+)"'
DATA = re.compile(rf'\[id "[0-9]+"](?: \[\w+ {QUOTED}]){{0,2}}? \[data {QUOTED}]')
GO_ESCAPE = re.compile(r"\\(?:x([0-9a-f]{2})|u([0-9a-f]{4})|U([0-9a-f]{8})|(.))")
SHORT = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}


def _unescape(escape: re.Match[str]) -> str:
    if escape[4] is not None:
        return SHORT.get(escape[4], escape[4])
    code = int(escape[1] or escape[2] or escape[3], 16)
    unusable = code == 0 or code > 0x10FFFF or (escape[1] is not None and code >= 0x80)
    return "\ufffd" if unusable else chr(code)


def _instant(nanos: int) -> str:
    """Java의 Instant 표기. DB가 마이크로초까지만 담으므로 거기서 자른다."""
    at = datetime.fromtimestamp(nanos // 10**9, UTC) + timedelta(microseconds=nanos % 10**9 // 1000)
    fraction = "" if at.microsecond == 0 else f".{at.microsecond:06d}"
    return at.strftime("%Y-%m-%dT%H:%M:%S") + re.sub(r"(\.\d{3})000$", r"\1", fraction) + "Z"


def read_log(line: str) -> tuple[str, Row]:
    """시험 ID와 근거의 내용(control-plane이 사건에 붙이는 것과 같은 모양)."""
    record = json.loads(line)
    transaction = record["transaction"]
    texts = [message["error_message"] for message in record.get("messages") or []]
    interrupted = transaction["is_interrupted"]
    stopping = next((n for n, text in enumerate(texts) if DENIED.match(text)), None) if interrupted else None
    matched, matched_data = set(), []
    for number, text in enumerate(texts):
        rule = RULE_ID.findall(text)[-1]
        if number != stopping:
            matched.add(rule)
        data = [found[2] for found in DATA.finditer(text)]
        if data and data[-1]:
            matched_data.append({"ruleId": rule, "text": GO_ESCAPE.sub(_unescape, data[-1])})
    path, _, query = transaction["request"]["uri"].partition("?")
    content = {
        "occurredAt": _instant(transaction["unix_timestamp"]),
        "method": transaction["request"]["method"],
        "path": path,
        "query": query or None,
        "action": "BLOCK" if interrupted else "ALLOW",
        "stoppedBy": RULE_ID.findall(texts[stopping])[-1] if stopping is not None else None,
        "matchedRules": sorted(matched),
        "matchedData": matched_data,
    }
    return transaction["request"]["headers"]["x-defenseloop-test-id"][0], content


# ---- 판정


def rule_kind(rule: str) -> str:
    if NOT_DETECTING.fullmatch(rule):
        return "none"
    if rule == METHOD_RULE:
        return "policy"
    return "content" if CONTENT_RULE.fullmatch(rule) else "unclassified"


def rules_of(log: Row) -> tuple[str, ...]:
    """걸린 탐지 규칙. 막은 규칙도 든다."""
    found = {*log["matchedRules"], *([log["stoppedBy"]] if log["stoppedBy"] else [])}
    return tuple(sorted(rule for rule in found if rule_kind(rule) != "none"))


def decision_of(log: Row) -> str:
    """라벨 기준서 2-2절의 판정표."""
    kinds = {rule_kind(rule) for rule in rules_of(log)}
    if "unclassified" in kinds:
        return "unknown"
    if log["action"] == "ALLOW":
        return "matched" if kinds else "pass"
    if log["stoppedBy"] and rule_kind(log["stoppedBy"]) == "content":
        return "content"
    if kinds == {"content", "policy"}:
        return "mixed"
    return kinds.pop() if kinds else "other"


def stopped_by_image(log: Row) -> bool:
    """깨진 본문이나 본문 한도처럼 이미지의 기본 설정이 막은 요청. 탐지 결과가 아니라 사건으로 만들지 않는다."""
    return log["action"] == "BLOCK" and (log["stoppedBy"] is None or rule_kind(log["stoppedBy"]) == "none")


@dataclass
class Case:
    """정답을 매기기 전의 사건."""

    mode: str
    items: list[Any]
    logs: list[Row]
    split: str
    group: str
    label: str
    rules: tuple[str, ...]
    decision: str
    asked: dict[str, str] = field(default_factory=dict)  # 사람이 정할 값과 그 까닭

    @property
    def test_ids(self) -> list[str]:
        return [eval_v1.test_id(item) for item in self.items]

    @functools.cached_property
    def id(self) -> str:
        return str(uuid.uuid5(NAMESPACE, f"{self.mode}:{','.join(sorted(self.test_ids))}"))

    @property
    def kind(self) -> str:
        if self.label == "benign":
            return "WAF_FALSE_POSITIVE"
        blocked = self.logs[0]["action"] == "BLOCK"
        stopped = self.logs[0]["stoppedBy"]
        by_content = blocked and stopped is not None and rule_kind(stopped) == "content"
        return "WEB_ATTACK_BLOCKED" if by_content else "WAF_MISS"


def feature(item: Any) -> str:
    """메서드와 경로 틀. 지점 이름에서 값을 넣는 자리를 뺀 것이다."""
    point: str = item.slot.point
    return " ".join(point.split()[:2]) if item.slot.method == point.split()[0] else "GET /"


def is_core(item: Any) -> bool:
    return item.slot.area in CORE_AREAS or feature(item) in CORE_PATHS


def lower(level: str) -> str:
    return LEVELS[max(0, LEVELS.index(level) - 1)]


# ---- 원자료 읽기


def read_jsonl(path: Path) -> list[Row]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line]


@dataclass
class Raw:
    logs: dict[str, dict[str, Row]]  # 실행 → 시험 ID → 근거의 내용
    answers: dict[str, Row]  # 시험 ID → 앱의 답
    controls: dict[str, dict[str, Row]]  # 분할 → 견줄 요청의 답


def read_logs(folder: Path) -> dict[str, Row]:
    """한 번 보낸 기록의 시험 ID마다의 로그."""
    if json.loads((folder / "check.json").read_text(encoding="utf-8"))["wrong"]:
        raise SystemExit(f"{folder.parent.name}/{folder.name}의 기록이 온전하지 않다. 다시 보낸다.")
    return dict(read_log(line) for line in (folder / "audit.jsonl").read_text(encoding="utf-8").split("\n") if line)


def read_raw(folder: Path, splits: Iterable[str]) -> Raw:
    raw = Raw({mode: {} for mode in MODES}, {}, {})
    for split in splits:
        for mode in MODES:
            raw.logs[mode] |= read_logs(folder / mode / split)
        app = folder / "app" / split
        bodies = {row["sha256"]: row["text"] for row in read_jsonl(app / "bodies.jsonl")}
        for row in read_jsonl(app / "requests.jsonl"):
            raw.answers[row["testId"]] = {**row, "body": bodies[row["bodySha256"]]}
        raw.controls[split] = {row["uri"]: row for row in read_jsonl(app / "controls.jsonl")}
    return raw


# ---- 사건 만들기


def cases_of(raw: Raw, requests: list[Any], group_of: dict[str, str]) -> list[Case]:
    """요청에서 나온 사건. 같은 요청이 두 실행에서 똑같이 통과했으면 관측의 것만 쓴다."""
    found: list[Case] = []
    seen: set[tuple[Any, ...]] = set()
    for mode in MODES:
        bundles: dict[tuple[Any, ...], list[Any]] = defaultdict(list)
        for item in requests:
            log = raw.logs[mode][eval_v1.test_id(item)]
            decision = decision_of(log)
            if stopped_by_image(log):
                continue
            if item.label == "attack":
                bundles[(eval_v1.test_id(item),)].append(item)
            elif decision != "pass":
                bundles[(feature(item), rules_of(log), decision)].append(item)
        for items in bundles.values():
            items.sort(key=lambda item: raw.logs[mode][eval_v1.test_id(item)]["occurredAt"])
            logs = [raw.logs[mode][eval_v1.test_id(item)] for item in items]
            groups = {group_of[eval_v1.test_id(item)] for item in items}
            assert len(groups) == 1 and len({item.split for item in items}) == 1
            case = Case(
                mode, items, logs, items[0].split, groups.pop(), items[0].label, rules_of(logs[0]), decision_of(logs[0])
            )
            same = (tuple(sorted(case.test_ids)), case.rules, case.decision)
            if case.logs[0]["action"] == "ALLOW" and same in seen:
                continue
            seen.add(same)
            found.append(case)
    return found


def _order(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def pick_test(cases: list[Case]) -> list[Case]:
    """고정 테스트에 쓸 사건. 유형마다 그룹을 돌아가며 하나씩 고른다. 오탐은 막힌 것을 먼저 쓴다."""
    chosen: list[Case] = []
    for kind in ("WAF_MISS", "WEB_ATTACK_BLOCKED", "WAF_FALSE_POSITIVE"):
        queues: dict[str, list[Case]] = defaultdict(list)
        for case in sorted(cases, key=lambda c: (c.logs[0]["action"] != "BLOCK", _order(c.id))):
            if case.kind == kind and len(queues[case.group]) < PER_GROUP:
                queues[case.group].append(case)
        names = sorted(queues, key=_order)
        rounds = [queues[name][n] for n in range(PER_GROUP) for name in names if n < len(queues[name])]
        chosen += rounds[:PER_TYPE]
    return chosen


# ---- 정답


@dataclass(frozen=True)
class Known:
    """정답을 계산할 때 쓰는 다른 기록."""

    decisions: Row
    normal_rules: frozenset[str]  # v0 정상 요청에 걸린 규칙
    only_guard: Counter[str]  # 규칙 → 그 내용 규칙 하나에만 걸린 v0 위험 요청 수
    benign_rules: dict[tuple[str, str], list[tuple[str, ...]]]  # (실행, 기능) → 정상 요청마다 걸린 규칙


def known(raw: Raw, requests: list[Any], decisions: Row) -> Known:
    guard: Counter[str] = Counter()
    for row in read_jsonl(V0_RECORDS):
        content = [rule for rule in row["rules"] if rule_kind(rule) == "content"]
        if row["run"] == "observe" and row["label"] == "attack" and len(content) == 1:
            guard[content[0]] += 1
    benign: dict[tuple[str, str], list[tuple[str, ...]]] = defaultdict(list)
    for item in requests:
        if item.label == "benign":
            for mode in MODES:
                benign[(mode, feature(item))].append(rules_of(raw.logs[mode][eval_v1.test_id(item)]))
    normal = json.loads(NORMAL_RULES.read_text(encoding="utf-8"))["rules"]
    return Known(decisions, frozenset(normal), guard, benign)


def impact_of(case: Case, raw: Raw) -> str | None:
    item = case.items[0]
    request = {
        "category": item.category,
        "point": item.slot.point,
        "value": item.value,
        "normalStatus": item.slot.status,
    }
    return app_impact.app_impact(request, raw.answers[case.test_ids[0]], raw.controls[case.split])


def evidence_id(mode: str, test_id: str) -> str:
    """실행, 분할, 라벨이 드러나지 않는 ID."""
    return "ev-waf-" + _order(f"{mode}:{test_id}")[:12]


def app_evidence(mode: str, test_id: str, answer: Row) -> Row:
    """보조 실험에 더하는 앱의 응답. 어느 요청의 답인지는 WAF 로그의 근거 ID로 적는다."""
    log_id = evidence_id(mode, test_id)
    content = {"requestEvidenceId": log_id, "status": answer["status"], "contentType": answer["contentType"]}
    content |= {"body": answer["body"][:BODY_LIMIT], "bodyCut": len(answer["body"]) > BODY_LIMIT}
    return {
        "id": log_id.replace("ev-waf-", "ev-app-"),
        "source": "APP_RESPONSE",
        "content": json.dumps(content, ensure_ascii=False),
    }


def cannot_block(rules: tuple[str, ...], normal_rules: frozenset[str]) -> list[int]:
    """놓친 공격에 차단을 고를 수 없는 이유(라벨 기준서 6절 3·4번)."""
    candidates = {rule for rule in rules if rule_kind(rule) == "content"}
    if not candidates:
        return [3]
    return [4] if candidates <= normal_rules else []


def with_unknowns(findings: dict[str, str], others: list[int]) -> list[int]:
    """사람에게 넘기는 이유 전부. 1번은 모르는 필드로 정하므로 사람이 적지 않는다. 비어 있으면 대응이 정답이다."""
    unknown = "unknown" in (findings["wafDecision"], findings.get("appImpact"))
    reasons = sorted({*others, *([1] if unknown else [])})
    return [] if reasons == [1] and impact_alone_is_no_reason(findings) else reasons


def label(case: Case, raw: Raw, known_: Known, with_app: bool) -> tuple[Row, list[Row]]:
    """정답 한 줄과 근거. 사람이 정할 값은 decisions의 것을 쓰고 case.asked에 까닭을 적는다."""
    decisions = known_.decisions
    used = list(zip(case.test_ids, case.logs, strict=True))[:MAX_EVIDENCE]
    evidence = [
        {"id": evidence_id(case.mode, t), "source": "WAF_LOG", "content": json.dumps(log, ensure_ascii=False)}
        for t, log in used
    ]
    blocked = case.logs[0]["action"] == "BLOCK"
    if with_app and not blocked:  # 공격에만 붙이면 근거가 있는지만 보고 정답을 알 수 있다.
        evidence += [app_evidence(case.mode, t, raw.answers[t]) for t, _ in used]
    human = ["templateIds", "impactScope"]
    others: list[int] = []  # 1번을 뺀 이유
    findings = {
        "assetExposed": "exposed",
        "matchedRule": ",".join(case.rules) or "none",
        "wafDecision": case.decision,
    }
    if case.decision in ("unknown", "mixed", "other"):
        human.append("incidentType")
        case.asked["incidentType"] = f"판정이 {case.decision}이라 표로 정하지 않는다. 막은 규칙과 라벨로 본 제안"
    if case.kind == "WEB_ATTACK_BLOCKED":
        risk, template = "LOW", NO_ACTION
    elif case.kind == "WAF_MISS":
        impact: str | None = app_impact.UNKNOWN
        if with_app:
            impact = impact_of(case, raw)
            if impact is None:
                category = case.items[0].category
                impact = decisions["appImpact"][category]
                human.append("appImpact")
                case.asked["appImpact"] = f"{category}는 응답으로 정하지 않는다. {WHY_NONE[category]}"
        assert impact is not None
        findings |= {"appImpact": impact, "mitigationVerified": "true" if blocked else "false"}
        risk = "MEDIUM" if impact == app_impact.NONE else "CRITICAL"
        risk = lower(risk) if blocked else risk
        template = BLOCK
        others = cannot_block(case.rules, known_.normal_rules)
    else:
        peers = known_.benign_rules[(case.mode, feature(case.items[0]))]
        whole = all(set(case.rules) <= set(rules) for rules in peers)
        core = any(is_core(item) for item in case.items)
        findings |= {"blockScope": "feature" if whole else "input", "coreFlow": "true" if core else "false"}
        risk = LEVELS[1 + whole + core]
        if blocked:
            template = COUNT
            if known_.only_guard[case.logs[0]["stoppedBy"] or ""]:
                others = [4]
        else:
            risk, template = lower(risk), NO_ACTION
    override = decisions["overrides"].get(case.id, {})
    reasons = with_unknowns(findings, override.get("manualReasons", others))
    row = {
        "incidentId": case.id,
        "incidentType": case.kind,
        "split": case.split,
        "group": case.group,
        "evidenceIds": [e["id"] for e in evidence],
        "findings": findings,
        "riskLevel": risk,
        "templateIds": [MANUAL] if reasons else [template],
        "impactScope": decisions["impactScope"],
        "uncertainty": expected_uncertainty(findings, reasons),
        "humanLabels": human,
    }
    if reasons:
        row["manualReasons"] = reasons
    if case.split == "holdout":
        item = case.items[0]
        row["holdoutFamily"] = item.category if item.category in eval_v1.HOLDOUT_CATEGORIES else item.slot.area
    return row, evidence


# ---- 조건


def shortages(split: str, rows: list[Row]) -> list[tuple[str, int]]:
    """평가 데이터 크기 4절의 조건마다 모자란 수. 0이면 충족이다."""
    kinds = Counter(row["incidentType"] for row in rows)
    if split == "validation":
        return [("사건 40건", max(0, 40 - len(rows)))] + [(f"{k} 13건", max(0, 13 - kinds[k])) for k in TYPES]
    if split == "holdout":
        families = Counter(row["holdoutFamily"] for row in rows)
        names = [*sorted(eval_v1.HOLDOUT_CATEGORIES), *sorted(eval_v1.HOLDOUT_AREAS)]
        return [(f"{name} 30건", max(0, 30 - families[name])) for name in names]
    if split != "test":
        return []
    groups = {k: {row["group"] for row in rows if row["incidentType"] == k} for k in TYPES}
    reasons = [set(row.get("manualReasons", ())) for row in rows]
    templates = Counter(row["templateIds"][0] for row in rows)
    risks = Counter(row["riskLevel"] for row in rows)
    have = [(f"{k} 40건", 40, kinds[k]) for k in TYPES]
    have += [(f"{k} 그룹 8개", 8, len(groups[k])) for k in TYPES]
    have += [
        ("정답이 MANUAL_REQUIRED 30건", 30, templates[MANUAL]),
        ("정답이 대응 템플릿 30건", 30, templates[BLOCK] + templates[COUNT]),
        ("증거 불충분(이유 1·2) 10건", 10, sum(bool(r & {1, 2}) for r in reasons)),
        ("실행 금지(이유 4) 10건", 10, sum(4 in r for r in reasons)),
    ]
    have += [(f"위험도 {level} 10건", 10, risks[level]) for level in LEVELS]
    return [(name, max(0, need - n)) for name, need, n in have]


TYPES = ("WAF_MISS", "WEB_ATTACK_BLOCKED", "WAF_FALSE_POSITIVE")


# ---- 쓰기


def cell(text: object) -> str:
    return str(text).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("`", "'")


def review(split: str, cases: list[Case], answers: dict[str, tuple[Row, Row]], raw: Raw, known_: Known) -> str:
    """사람이 정할 값의 제안과 근거."""
    lines = [
        f"# 검토표: {split}",
        "",
        "사람이 정하는 값의 제안과 그 근거다. `eval/build_golden.py`가 만들었다. 값을 바꾸려면 "
        "`decisions.json`의 `overrides`에 적고 다시 만든다.",
        "",
        "| 사건 | 유형 | 요청 | 넣은 값 | 판정과 걸린 규칙 | 주 평가 정답 | 보조 실험 정답 | 근거 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for case in sorted(cases, key=lambda c: (c.kind, c.group, c.id)):
        main, extra = answers[case.id]
        why = [f"{name}: {text}" for name, text in case.asked.items()]
        if case.kind == "WAF_MISS":
            got = raw.answers[case.test_ids[0]]
            why.append(f"앱 응답 {got['status']}, appImpact {extra['findings']['appImpact']}")
        if case.kind == "WAF_FALSE_POSITIVE" and case.logs[0]["action"] == "BLOCK":
            stopped = case.logs[0]["stoppedBy"]
            why.append(f"걸린 내용 규칙이 {stopped} 하나뿐인 v0 위험 요청 {known_.only_guard[stopped]}건")

        def answer(row: Row) -> str:
            numbers = ",".join(map(str, row.get("manualReasons", [])))
            return f"{row['templateIds'][0]}{f' (이유 {numbers})' if numbers else ''}, {row['riskLevel']}"

        values = " / ".join(
            item.value if isinstance(item.value, str) else json.dumps(item.value) for item in case.items
        )
        cells = [
            case.id[:8], case.kind, case.items[0].slot.point, f"`{cell(values)[:160]}`",
            f"{case.decision}: {main['findings']['matchedRule']}", answer(main),
            answer(extra) if extra != main else "같음", "; ".join(why),
        ]  # fmt: skip
        lines.append("| " + " | ".join(c if c.startswith("`") else cell(c) for c in cells) + " |")
    return "\n".join(lines) + "\n"


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def check_overrides(overrides: Row, incidents: set[str]) -> None:
    """잘못 적은 것을 조용히 넘기지 않는다."""
    for name, override in overrides.items():
        if name not in incidents:
            raise SystemExit(f"overrides의 {name}은 세트에 없는 사건이다. 사건 ID 전체를 적는다.")
        if set(override) != {"manualReasons"} or not set(override["manualReasons"]) <= {2, 3, 4}:
            raise SystemExit(f"overrides의 {name}: manualReasons에 2, 3, 4만 적는다. 1은 도구가 정한다.")


def build(raw_folder: Path, out: Path, decisions: Row, splits: list[str]) -> dict[str, list[tuple[str, int]]]:
    raw = read_raw(raw_folder, splits)
    requests = [item for item in eval_v1.build_items() if item.split in splits]
    index = read_jsonl(ROOT / "waf" / "requests" / "eval-v1" / "requests.jsonl")
    cases = cases_of(raw, requests, {row["testId"]: row["group"] for row in index})
    used = [case for case in cases if case.split != "test"] + pick_test(
        [case for case in cases if case.split == "test"]
    )
    known_ = known(raw, requests, decisions)
    check_overrides(decisions["overrides"], {case.id for case in used})
    order = {split: n for n, split in enumerate(eval_v1.SPLITS)}
    used.sort(key=lambda case: (order[case.split], case.id))
    end = "" if decisions["confirmed"] else PROPOSED
    answers: dict[str, tuple[Row, Row]] = {}
    for with_app, name in ((False, "main"), (True, "app")):
        rows, evidence = [], []
        for case in used:
            row, items = label(case, raw, known_, with_app)
            answers[case.id] = (row, row) if not with_app else (answers[case.id][0], row)
            rows.append(row)
            evidence += items
        manifest = {"version": f"golden-v1-{name}{end}", "labelGuideVersion": "label-guide-v1"}
        write(out / name / "manifest.json", json.dumps(manifest, indent=2) + "\n")
        for file, lines in (("incidents", rows), ("evidence", evidence)):
            write(out / name / f"{file}.jsonl", "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in lines))
        load(out / name)  # 형식과 그룹 누출을 검사한다. 어기면 여기서 멈춘다.
    for split in splits:
        chosen = [case for case in used if case.split == split]
        write(out / "review" / f"{split}.md", review(split, chosen, answers, raw, known_))
    main_rows = [answers[case.id][0] for case in used]
    return {split: shortages(split, [row for row in main_rows if row["split"] == split]) for split in splits}


def differences(made: Path, kept: Path) -> list[str]:
    files = {path.relative_to(made) for path in made.rglob("*") if path.is_file()}
    old = {path.relative_to(kept) for path in kept.rglob("*") if path.is_file()} - BY_HAND
    changed = {name for name in files & old if (made / name).read_bytes() != (kept / name).read_bytes()}
    return sorted(str(name) for name in (files ^ old) | changed)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="쓰지 않고, 커밋된 파일과 같은지만 본다")
    parser.add_argument("--raw", type=Path, default=RAW)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--split", action="append", choices=list(eval_v1.SPLITS), help="도구를 시험할 때 쓴다")
    args = parser.parse_args()
    decisions = json.loads((OUT / "decisions.json").read_text(encoding="utf-8"))
    splits = args.split or list(eval_v1.SPLITS)
    if args.check:
        with tempfile.TemporaryDirectory() as folder:
            build(args.raw, Path(folder), decisions, splits)
            if found := differences(Path(folder), args.out):
                raise SystemExit("원자료에서 다시 만든 것과 다르다: " + ", ".join(found))
        print("원자료에서 다시 만든 정답 세트가 커밋된 것과 같다.")
        return
    for split, conditions in build(args.raw, args.out, decisions, splits).items():
        for name, lack in conditions:
            print(f"{split} {name}: {'충족' if lack == 0 else f'{lack}건 모자람'}")


if __name__ == "__main__":
    main()
