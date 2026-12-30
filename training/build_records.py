"""LoRA 학습 레코드를 만든다. 무엇을 넣고 뺐는지는 판마다의 README.md(데이터 카드)에 있다.

저장소 루트에서 실행. <판>은 training/ 아래의 폴더 이름이다(예: s1-v3).
  uv run --project services/agent python training/build_records.py prepare <판>       # 사건마다 줄 문서를 찾는다
  uv run --project services/agent python training/build_records.py build <판>         # 레코드를 다시 만든다
  uv run --project services/agent python training/build_records.py build <판> --check # 커밋된 파일과 같은지만 본다
  uv run --project services/agent python training/build_records.py export <판> <파일> # TRL이 읽는 파일을 만든다

prepare만 Docker(PostgreSQL)와 Ollama(bge-m3)가 필요하다. 모델에게 답을 묻는 일은 하지 않는다.
test와 holdout의 기록과 정답은 쓰지 않는다. 값이 비슷한지 볼 때만 두 분할의 요청 값과 견주고, 화면에는 내지 않는다.
"""

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "services" / "agent"
sys.path[:0] = [str(ROOT / "eval"), str(ROOT / "waf" / "requests"), str(AGENT / "tests")]

import build_golden as golden  # noqa: E402  # eval_v1을 먼저 읽어 두므로 train_v1보다 앞에 둔다
import pairs_v1  # noqa: E402
import train_v1  # noqa: E402
import types_v1  # noqa: E402
from build_golden import Case, Row, eval_v1, read_jsonl  # noqa: E402
from defenseloop_agent.analysis import FIELDS, add_knowledge, messages, prompt_version, with_documents  # noqa: E402
from defenseloop_agent.embeddings import HttpEmbedder  # noqa: E402
from defenseloop_agent.generated.analysis_request import AnalysisRequest, EvidenceItem  # noqa: E402
from defenseloop_agent.knowledge import Chunk, load  # noqa: E402
from defenseloop_agent.search import SOURCE, connect, index  # noqa: E402
from postgres import migrated_database  # noqa: E402

TRAIN_RAW = ROOT / "experiments" / "run-train-v1-local" / "results"
TYPES_RAW = ROOT / "experiments" / "run-types-v1-local" / "results"
PAIRS_RAW = ROOT / "experiments" / "run-pairs-v1-local" / "results"
EMBEDDING_URL = os.environ.get("EMBEDDING_URL", "http://127.0.0.1:11434/v1")
ASSETS = ["asset-juice-shop"]
# control-plane이 주는 순서다. 순서가 바뀌면 프롬프트가 달라진다.
TEMPLATES = ["waf-rule-block-v1", "waf-rule-count-v1", "NO_ACTION", "MANUAL_REQUIRED"]
HOLDOUT_RULES = "932"  # 명령 주입(hold-out 계열)을 찾는 규칙의 앞자리
YEAR_START = 1_767_225_600  # 2026-01-01T00:00:00Z
YEAR_MICROSECONDS = 365 * 24 * 60 * 60 * 10**6

AMBIGUOUS = "사람이 뺌"
UNKNOWABLE = "이유 4번"
TWIN = "이유 4번인 통과 공격과 같은 요청"
HIDDEN = "값이 로그에 보이지 않음"
SIMILAR = "다른 분할의 값과 비슷함"
HOLDOUT = "hold-out 계열의 규칙에 걸림"


@dataclass(frozen=True)
class Version:
    """레코드 한 벌. 한 커밋에서 여러 판을 학습해 견줄 수 있게 앞의 판도 남긴다."""

    folder: Path
    guide: str
    """정답을 정한 라벨 기준서의 버전"""
    new_types: bool
    """새 유형 세트(types-v1)의 학습 분할도 넣는지"""
    pairs: bool = False
    """빠진 짝 세트(pairs-v1)의 학습 분할도 넣는지"""


VERSIONS = {
    "s1-v2": Version(ROOT / "training" / "s1-v2", "label-guide-v1", new_types=False),
    "s1-v3": Version(ROOT / "training" / "s1-v3", "label-guide-v2", new_types=True),
    "s1-v4": Version(ROOT / "training" / "s1-v4", "label-guide-v2", new_types=True, pairs=True),
}


@dataclass(frozen=True)
class Labeled:
    """정답이 정해진 사건."""

    source: str
    """요청 세트의 이름"""
    case: Case
    label: Row
    """정답 세트(eval/golden-v1)와 같은 모양의 정답 한 줄"""


# ---- 사건과 정답


def read_decisions(version: Version) -> Row:
    decisions: Row = json.loads((version.folder / "decisions.json").read_text(encoding="utf-8"))
    if decisions["confirmed"] is not True:
        raise SystemExit("사람이 확정하지 않은 정답으로는 레코드를 만들지 않는다.")
    return decisions


def holdout_requests(raw: Path, name: str) -> list[str]:
    """더한 세트의 학습 분할에서 관측이 명령 주입 규칙에 걸린 요청. 관측과 차단을 모두 쓰지 않는다(ADR-016).

    차단에서는 다른 규칙이 먼저 막아 보이지 않을 수 있어, 사건마다 걸린 규칙으로는 다 빼지 못한다.
    """
    path = raw / "rules.json"
    if not path.exists():
        raise SystemExit(f"{path.name}이 없다. 보내다가 멈춘 기록이라 쓰지 않는다.")
    excluded = json.loads(path.read_text(encoding="utf-8"))["excluded"]
    return [row["testId"] for row in excluded if row["set"] == name]


def labeled(version: Version, decisions: Row) -> tuple[list[Labeled], list[tuple[Labeled, list[str]]]]:
    """학습 분할의 사건과, 뺀 요청뿐이라 통째로 빠지는 사건과 그 까닭. 정답 세트에 있는 사건은 그 정답을 그대로 쓴다."""
    old = [item for item in eval_v1.build_items() if item.split == train_v1.SPLIT]
    # 보낸 순서다. 사건은 세트마다 따로 묶는다.
    sent = [("train-v1", train_v1.build_items(), TRAIN_RAW, "train-v1")]
    dropped = dict.fromkeys(decisions["excludedRequests"], AMBIGUOUS)
    if version.new_types:
        types = [item for item in types_v1.build_items() if item.split == train_v1.SPLIT]
        sent.append(("types-v1", types, TYPES_RAW, "types-v1-train"))
        dropped |= dict.fromkeys(holdout_requests(TYPES_RAW, "types-v1-train"), HOLDOUT)
    if version.pairs:
        pairs = [item for item in pairs_v1.build_items() if item.split == train_v1.SPLIT]
        sent.append(("pairs-v1", pairs, PAIRS_RAW, "pairs-v1-train"))
        dropped |= dict.fromkeys(holdout_requests(PAIRS_RAW, "pairs-v1-train"), HOLDOUT)
    new = [item for _, items, _, _ in sent for item in items]
    if unknown := dropped.keys() - {eval_v1.test_id(item) for item in new}:
        raise SystemExit(f"excludedRequests나 rules.json에 새 세트에 없는 요청이 있다: {sorted(unknown)}")
    groups, _ = eval_v1.group_items([*old, *new])
    group_of = {eval_v1.test_id(item): groups.find(item.unit) for item in [*old, *new]}
    logs = {mode: golden.read_logs(golden.RAW / mode / "train") for mode in golden.MODES}
    raw = golden.Raw(logs, {}, {})
    fixed = {row["incidentId"]: row for row in read_jsonl(golden.OUT / "main" / "incidents.jsonl")}
    found = [Labeled("eval-v1", case, fixed[case.id]) for case in golden.cases_of(raw, old, group_of)]
    left_out: list[tuple[Labeled, list[str]]] = []

    before = old
    for source, items, folder, name in sent:
        for mode in golden.MODES:
            logs[mode] |= golden.read_logs(folder / mode / name)
        # 기능 전체가 걸렸는지는 전에 보낸 정상 요청까지 합쳐서 본다. 뺀 요청도 정상 요청인 것은 같으므로 함께 센다.
        # 뒤에 보낸 것은 세지 않는다. 세트를 더해도 앞의 정답이 바뀌지 않는다.
        before = [*before, *items]
        known = golden.known(raw, before, decisions)

        def answered(case: Case, source: str = source, known: golden.Known = known) -> Labeled:
            return Labeled(source, case, golden.label(case, raw, known, False)[0])

        kept = [item for item in items if eval_v1.test_id(item) not in dropped]
        found += [answered(case) for case in golden.cases_of(raw, kept, group_of)]
        # 다른 요청과 한 사건으로 묶여 있던 것은 그 요청만 빠지고 사건은 남는다.
        left_out += [
            (answered(case), sorted({dropped[id_] for id_ in case.test_ids}))
            for case in golden.cases_of(raw, items, group_of)
            if dropped.keys() >= set(case.test_ids)
        ]
    golden.check_overrides(decisions["overrides"], {i.case.id for i in found if i.source != "eval-v1"})
    return found, left_out


def value_is_visible(case: Case) -> bool:
    """요청에 넣은 값이 로그에 남았는지. 주소에 넣은 값은 늘 남고, 나머지는 규칙이 걸린 자리의 글로만 남는다."""
    slot = case.items[0].slot
    texts = [data for data in case.logs[0]["matchedData"] if data["ruleId"] != golden.METHOD_RULE]
    return slot.in_path or "?" in slot.uri or bool(texts)


def reasons_to_exclude(incidents: Sequence[Labeled]) -> dict[str, list[str]]:
    """사건 ID마다 학습에서 빼는 까닭. 비어 있으면 넣는다. 까닭은 데이터 카드에 설명한다."""
    unknowable = {i.case.id for i in incidents if 4 in i.label.get("manualReasons", [])}
    passed = {tuple(i.case.test_ids) for i in incidents if i.case.id in unknowable and i.case.label == "attack"}
    typed = [item for i in incidents for item in i.case.items if item.typed]
    others = [*eval_v1.build_items(), *types_v1.build_items(), *pairs_v1.build_items()]
    close = {eval_v1.test_id(item) for item in train_v1.similar(typed, others)}
    found = {}
    for i in incidents:
        checks = {
            UNKNOWABLE: i.case.id in unknowable,
            TWIN: i.case.id not in unknowable and tuple(i.case.test_ids) in passed,
            HIDDEN: not value_is_visible(i.case),
            SIMILAR: not close.isdisjoint(i.case.test_ids),
            HOLDOUT: any(rule.startswith(HOLDOUT_RULES) for rule in i.case.rules),
        }
        found[i.case.id] = [reason for reason, applies in checks.items() if applies]
    return found


# ---- 레코드


def made_up_time(incident_id: str) -> str:
    """사건 ID로 정한 시각. 원래 시각은 실행마다 몇 초 안에 몰려 있어 시각만 외워도 막혔는지 맞힌다."""
    offset = int(hashlib.sha256(incident_id.encode()).hexdigest(), 16) % YEAR_MICROSECONDS
    return golden._instant((YEAR_START * 10**6 + offset) * 1000)


def request_of(case: Case) -> AnalysisRequest:
    """control-plane이 에이전트에게 주는 것과 같은 모양. 시각을 바꾸고 첫 로그만 넣는다."""
    log = case.logs[0] | {"occurredAt": made_up_time(case.id)}
    evidence = EvidenceItem(
        id=golden.evidence_id(case.mode, case.test_ids[0]),
        source="WAF_LOG",
        content=json.dumps(log, ensure_ascii=False),
    )
    return AnalysisRequest(incidentId=case.id, assets=ASSETS, templates=TEMPLATES, evidence=[evidence])


def answer_of(incident: Labeled, evidence_ids: list[str]) -> Row:
    """계약의 AnalysisResult. 판단은 에이전트가 정한 순서로 적고 입력에 있는 로그를 근거로 든다.

    정답의 uncertainty는 모델에게 묻지 않는 값이라 넣지 않는다(ADR-015).
    """
    label = incident.label
    findings = label["findings"]
    if unknown := findings.keys() - set(FIELDS):
        raise ValueError(f"에이전트가 모르는 판단 항목이다: {sorted(unknown)}")
    return {
        "incidentId": label["incidentId"],
        "incidentType": label["incidentType"],
        "riskLevel": label["riskLevel"],
        "findings": [
            {"field": field, "value": findings[field], "evidenceIds": evidence_ids}
            for field in FIELDS
            if field in findings
        ],
        "templateId": label["templateIds"][0],
        "impactScope": label["impactScope"],
    }


def record_of(incident: Labeled, document_ids: list[str]) -> Row:
    """basis부터 아래는 사람이 볼 것이라 모델에게 주지 않는다."""
    case, asked = incident.case, request_of(incident.case)
    return {
        "request": asked.model_dump(),
        "documentIds": document_ids,
        "answer": answer_of(incident, [item.id for item in asked.evidence]),
        "basis": {
            "label": case.label,
            "category": case.items[0].category,
            "run": case.mode,
            "values": [item.value for item in case.items],
            "manualReasons": incident.label.get("manualReasons", []),
        },
        "group": case.group,
        "source": incident.source,
        "testIds": case.test_ids,
    }


def completion(answer: Row) -> str:
    """모델이 지금 내는 답과 같은 모양. 이름순이고 빈칸과 줄바꿈이 없다."""
    return json.dumps(answer, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def conversation(record: Row, documents: dict[str, EvidenceItem]) -> Row:
    """TRL의 대화형 prompt·completion. 메시지는 에이전트가 물을 때 쓰는 함수로 만든다."""
    asked = with_documents(
        AnalysisRequest.model_validate(record["request"]), [documents[id_] for id_ in record["documentIds"]]
    )
    said = {"role": "assistant", "content": completion(record["answer"])}
    return {"prompt": messages(asked), "completion": [said]}


def contradictions(records: Iterable[Row]) -> list[list[str]]:
    """시각과 ID를 빼면 입력이 같은데 정답이 다른 사건들. 무엇을 배워도 한쪽은 틀린다."""
    seen: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for record in records:
        log = json.loads(record["request"]["evidence"][0]["content"])
        del log["occurredAt"]
        answer = record["answer"]
        findings = {finding["field"]: finding["value"] for finding in answer["findings"]}
        rest = {key: value for key, value in answer.items() if key not in ("incidentId", "findings")}
        seen[json.dumps(log, sort_keys=True)][json.dumps([findings, rest], sort_keys=True)].append(answer["incidentId"])
    return [[id_ for ids in answers.values() for id_ in ids] for answers in seen.values() if len(answers) > 1]


# ---- 내용을 읽지 않고 맞히는 요령


def shortcuts(training: Sequence[Case], validation: Sequence[Case]) -> dict[str, dict[str, float]]:
    """요령마다, 그것만으로 공격과 정상을 가를 때의 균형 정확도(두 재현율의 평균).

    학습의 규칙 요령은 그룹을 하나씩 빼고 나머지로 만든다. 가르지 못하는 사건은 반만 맞힌 것으로 센다.
    """

    def text(case: Case) -> str:
        return str(case.items[0].value)

    def symbols(case: Case) -> int:
        return len(re.findall(r"[^\w\s]", text(case)))

    def combined(case: Case) -> bool:
        """학습 값을 보고 고른 조합. 겉모양 하나씩은 train_v1의 검사가 75%로 막는다."""
        quoted = "'" in text(case) or '"' in text(case)
        return not text(case).endswith((".", "?", "!", ")")) and (symbols(case) >= 7 or quoted)

    def unseen_rule(case: Case, others: Sequence[Case]) -> float:
        normal = {rule for other in others if other.label == "benign" for rule in other.rules}
        return float(not set(case.rules) <= normal)

    def bundle(case: Case, others: Sequence[Case]) -> float:
        labels = Counter(other.label for other in others if other.rules == case.rules)
        return 0.5 if labels["attack"] == labels["benign"] else float(labels["attack"] > labels["benign"])

    guesses: dict[str, Callable[[Case, Sequence[Case]], float]] = {
        "기호가 5개 이상이면 공격": lambda case, _: float(symbols(case) >= 5),
        "기호·따옴표·끝 글자를 합친 요령": lambda case, _: float(combined(case)),
        "학습의 정상에 없던 규칙이 걸리면 공격": unseen_rule,
        "걸린 규칙 묶음을 외움": bundle,
    }

    def accuracy(guess: Callable[[Case, Sequence[Case]], float], cases: Sequence[Case], leave_out: bool) -> float:
        right: dict[str, list[float]] = defaultdict(list)
        for case in cases:
            others = [other for other in training if other.group != case.group] if leave_out else training
            says_attack = guess(case, others)
            right[case.label].append(says_attack if case.label == "attack" else 1 - says_attack)
        return round(sum(sum(scores) / len(scores) for scores in right.values()) / len(right), 3)

    return {
        name: {"training": accuracy(guess, training, True), "validation": accuracy(guess, validation, False)}
        for name, guess in guesses.items()
    }


def validation_cases() -> list[Case]:
    items = [item for item in eval_v1.build_items() if item.split == "validation"]
    logs = {mode: golden.read_logs(golden.RAW / mode / "validation") for mode in golden.MODES}
    return golden.cases_of(golden.Raw(logs, {}, {}), items, defaultdict(str))


# ---- 쓰기


def lines(rows: Iterable[Row]) -> str:
    return "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def read_documents(version: Version) -> dict[str, EvidenceItem]:
    return {row["id"]: EvidenceItem.model_validate(row) for row in read_jsonl(version.folder / "documents.jsonl")}


def build(version: Version) -> dict[str, str]:
    """파일 이름마다의 내용. 문서 검색 결과(retrieval.json, documents.jsonl)는 prepare가 만든 것을 읽는다."""
    incidents, dropped = labeled(version, read_decisions(version))
    excluded = reasons_to_exclude(incidents)
    used = sorted((i for i in incidents if not excluded[i.case.id]), key=lambda i: i.case.id)
    retrieval = json.loads((version.folder / "retrieval.json").read_text(encoding="utf-8"))
    if used_ids := {i.case.id for i in used} ^ retrieval["documentIds"].keys():
        raise SystemExit(f"문서를 찾은 사건과 쓸 사건이 {len(used_ids)}건 다르다. prepare를 다시 돌린다.")
    records = [record_of(i, retrieval["documentIds"][i.case.id]) for i in used]
    if missing := {id_ for record in records for id_ in record["documentIds"]} ^ read_documents(version).keys():
        raise SystemExit(f"documents.jsonl과 레코드가 쓰는 문서가 {len(missing)}개 다르다. prepare를 다시 돌린다.")
    if found := contradictions(records):
        raise SystemExit(f"입력이 같은데 정답이 다른 사건이 있다: {found}")

    left_out = [(i, excluded[i.case.id]) for i in incidents if excluded[i.case.id]]
    left_out += dropped
    left_out.sort(key=lambda pair: pair[0].case.id)
    excluded_rows = [
        {
            "incidentId": i.case.id,
            "reasons": reasons,
            "incidentType": i.label["incidentType"],
            "templateId": i.label["templateIds"][0],
            "source": i.source,
            "run": i.case.mode,
            "testIds": i.case.test_ids,
        }
        for i, reasons in left_out
    ]

    attacks = [record for record in records if record["basis"]["label"] == "attack"]

    def count(value: Callable[[Row], str], among: Sequence[Row] = records) -> dict[str, int]:
        return dict(sorted(Counter(value(record) for record in among).items()))

    text = lines(records)
    manifest = {
        "version": version.folder.name,
        "labelGuideVersion": version.guide,
        "promptVersion": retrieval["promptVersion"],
        "knowledge": retrieval["knowledge"],
        "embeddingModel": retrieval["embeddingModel"],
        "files": {
            "records.jsonl": sha256(text),
            "documents.jsonl": sha256((version.folder / "documents.jsonl").read_text(encoding="utf-8")),
        },
        "records": len(records),
        "groups": len({record["group"] for record in records}),
        "counts": {
            "source": count(lambda r: r["source"]),
            "incidentType": count(lambda r: r["answer"]["incidentType"]),
            "templateId": count(lambda r: r["answer"]["templateId"]),
            "riskLevel": count(lambda r: r["answer"]["riskLevel"]),
            "label": count(lambda r: r["basis"]["label"]),
            "attackCategory": count(lambda r: r["basis"]["category"], attacks),
        },
        "excluded": {
            "incidents": len(excluded_rows),
            "reasons": dict(sorted(Counter(reason for _, reasons in left_out for reason in reasons).items())),
        },
        "shortcuts": shortcuts([i.case for i in used], validation_cases()),
    }
    return {
        "records.jsonl": text,
        "excluded.jsonl": lines(excluded_rows),
        "manifest.json": json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
    }


def knowledge_version(chunks: Iterable[Chunk]) -> str:
    """지금 문서 전체의 판. 조각의 ID는 내용으로 정해진다."""
    return f"chunks-{sha256(chr(10).join(sorted(chunk.evidence_id for chunk in chunks)))[:12]}"


def prepare(version: Version) -> None:
    """쓸 사건마다 에이전트와 같은 방법으로 문서를 찾는다."""
    incidents, _ = labeled(version, read_decisions(version))
    excluded = reasons_to_exclude(incidents)
    used = sorted((i.case for i in incidents if not excluded[i.case.id]), key=lambda case: case.id)
    embedder = HttpEmbedder(EMBEDDING_URL, "bge-m3")
    chunks = load(AGENT / "knowledge")
    found: dict[str, list[str]] = {}
    documents: dict[str, EvidenceItem] = {}
    with migrated_database() as url, connect(url) as conn:
        indexed = index(conn, embedder, chunks)
        for case in used:
            asked, result = add_knowledge(conn, embedder, request_of(case))
            given = [item for item in asked.evidence if item.source == SOURCE]
            found[case.id] = [item.id for item in given]
            documents |= {item.id: item for item in given}
            model = result.embedding_model
    retrieval = {
        "promptVersion": prompt_version(),
        "knowledge": knowledge_version(chunks),
        "snapshot": indexed.snapshot,
        "embeddingModel": model,
        "documentIds": found,
    }
    golden.write(version.folder / "retrieval.json", json.dumps(retrieval, ensure_ascii=False, indent=2) + "\n")
    golden.write(version.folder / "documents.jsonl", lines(documents[id_].model_dump() for id_ in sorted(documents)))
    print(f"사건 {len(found)}건에 문서 {len(documents)}개. {indexed.snapshot}")


def export(version: Version, path: Path) -> None:
    """학습 도구가 읽는 파일을 만든다. 폴더의 파일이 섞였거나 지시문이나 문서가 레코드를 만든 때와 다르면 멈춘다."""
    read_decisions(version)  # 레코드를 만든 뒤에 확정을 되돌렸으면 멈춘다.
    manifest = json.loads((version.folder / "manifest.json").read_text(encoding="utf-8"))
    now = {
        "version": version.folder.name,
        "files": {name: sha256((version.folder / name).read_text(encoding="utf-8")) for name in manifest["files"]},
        "promptVersion": prompt_version(),
        "knowledge": knowledge_version(load(AGENT / "knowledge")),
    }
    if changed := [name for name, value in now.items() if manifest[name] != value]:
        raise SystemExit(f"레코드를 만든 때와 {', '.join(changed)}이 다르다. prepare와 build를 다시 돌린다.")
    documents = read_documents(version)
    records = read_jsonl(version.folder / "records.jsonl")
    golden.write(path, lines(conversation(record, documents) for record in records))
    print(
        f"{path}에 {version.folder.name} {len(records)}건을 썼다. 학습할 때 max_length로 답이 잘리지 않는지 확인한다."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="LoRA 학습 레코드를 만든다")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("prepare", "사건마다 줄 문서를 찾는다"),
        ("build", "레코드를 만든다"),
        ("export", "TRL이 읽는 파일을 만든다"),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("version", choices=VERSIONS)
        if name == "build":
            command.add_argument("--check", action="store_true", help="쓰지 않고, 커밋된 파일과 같은지만 본다")
        if name == "export":
            command.add_argument("path", type=Path)
    args = parser.parse_args()
    version = VERSIONS[args.version]
    if args.command == "prepare":
        prepare(version)
    elif args.command == "export":
        export(version, args.path)
    else:
        files = build(version)
        if args.check:
            if changed := [
                name for name, text in files.items() if (version.folder / name).read_text(encoding="utf-8") != text
            ]:
                raise SystemExit("원자료에서 다시 만든 것과 다르다: " + ", ".join(changed))
            print(f"{args.version}: 원자료에서 다시 만든 것이 커밋된 것과 같다.")
            return
        for name, text in files.items():
            golden.write(version.folder / name, text)
        print(files["manifest.json"])


if __name__ == "__main__":
    main()
