import copy
import json
import re
import shutil
from collections import defaultdict
from dataclasses import replace
from itertools import combinations
from pathlib import Path
from typing import Any

import build_records as records
import pairs_v1
import pytest
import types_v1
from build_golden import Case, eval_v1, read_jsonl, read_logs, rules_of
from build_golden import known as count
from build_records import VERSIONS, Labeled, Version
from defenseloop_agent.analysis import FIELDS, messages, response_schema, with_documents
from defenseloop_agent.generated.analysis_request import AnalysisRequest, EvidenceItem
from defenseloop_agent.generated.analysis_result import AnalysisResult
from defenseloop_agent.knowledge import load
from defenseloop_agent.search import SOURCE, route_matches

RUN = records.ROOT / "experiments" / "run-agent-v1-local" / "inputs"


@pytest.fixture(scope="module", params=VERSIONS)
def version(request: pytest.FixtureRequest) -> Version:
    return VERSIONS[request.param]


@pytest.fixture(scope="module")
def made(version: Version) -> list[dict[str, Any]]:
    return read_jsonl(version.folder / "records.jsonl")


@pytest.fixture(scope="module")
def incidents(version: Version) -> list[Labeled]:
    return records.labeled(version, records.read_decisions(version))[0]


def asked_of(record: dict[str, Any], documents: dict[str, EvidenceItem]) -> AnalysisRequest:
    request = AnalysisRequest.model_validate(record["request"])
    return with_documents(request, [documents[id_] for id_ in record["documentIds"]])


def without_times(asked: AnalysisRequest) -> AnalysisRequest:
    """시각만 지운다. 나머지는 글자까지 견준다."""
    evidence = [
        item.model_copy(update={"content": re.sub(r'"occurredAt": "[^"]*"', '"occurredAt": ""', item.content)})
        for item in asked.evidence
    ]
    return asked.model_copy(update={"evidence": evidence})


def test_messages_are_what_the_agent_sends(version: Version, made: list[dict[str, Any]]) -> None:
    """시각과 문서의 순서만 빼고, 분석 에이전트를 학습 분할에 돌리려고 만들어 둔 입력과 글자까지 같다."""
    retrieval = json.loads((version.folder / "retrieval.json").read_text(encoding="utf-8"))
    # 에이전트 실험의 입력을 다른 문서로 다시 만들면 문서는 견줄 수 없다. 로그는 그래도 견준다.
    same_documents = (RUN / "snapshot.txt").read_text(encoding="utf-8").strip() == retrieval["snapshot"]
    sent = {row["incidentId"]: AnalysisRequest.model_validate(row) for row in read_jsonl(RUN / "train.jsonl")}
    known = records.read_documents(version)
    compared = 0
    for record in made:
        if record["source"] == "eval-v1" and len(record["testIds"]) == 1:
            given = sent[record["request"]["incidentId"]]
            # 그 입력은 낱말 점수가 같은 두 조각의 앞뒤를 고정하기 전에 만들었다(TS-009).
            # 문서가 같은지만 보고 순서는 견주지 않는다.
            found = {item.id: item for item in given.evidence if item.source == SOURCE and same_documents}
            assert not same_documents or found.keys() == set(record["documentIds"])
            documents = [found[id_] for id_ in record["documentIds"] if same_documents]
            logs = given.model_copy(update={"evidence": [i for i in given.evidence if i.source != SOURCE]})
            expected = messages(without_times(with_documents(logs, documents)))
            made_now = asked_of(record if same_documents else record | {"documentIds": []}, known)
            assert messages(without_times(made_now)) == expected
            compared += 1
    assert compared > 0


def test_documents_are_decided_by_the_log_alone(version: Version, made: list[dict[str, Any]]) -> None:
    """문서나 그 순서가 로그 말고 다른 것에 따라 달라지면, 문서만 보고 정답을 맞힐 수 있다."""
    chunks = {chunk.evidence_id: chunk for chunk in load(records.AGENT / "knowledge")}
    retrieval = json.loads((version.folder / "retrieval.json").read_text(encoding="utf-8"))
    if records.knowledge_version(chunks.values()) != retrieval["knowledge"]:
        pytest.skip("레코드를 만든 뒤에 지식 문서가 바뀌었다")
    assert all(item.content == chunks[id_].content for id_, item in records.read_documents(version).items())

    same_log: dict[Any, list[str]] = {}
    searched: dict[Any, list[list[str]]] = defaultdict(list)
    for record in made:
        log = json.loads(record["request"]["evidence"][0]["content"])
        rules = [rule for rule in (log["stoppedBy"], *log["matchedRules"]) if rule]

        def wanted(id_: str, log: Any = log, rules: list[str] = rules) -> bool:
            return any(
                route_matches(key, log["method"], log["path"]) or key.removeprefix("rule:") in rules
                for key in chunks[id_].keys
            )

        ids = record["documentIds"]
        by_key = [id_ for id_ in ids if wanted(id_)]
        rest = ids[len(by_key) :]
        # 경로와 규칙의 설명이 앞에 오고, 자리가 모자랄 때만 빠진다.
        assert ids == by_key + rest
        assert len(by_key) == min(sum(map(wanted, chunks)), len(ids) - len(rest))
        assert same_log.setdefault((log["method"], log["path"], *rules, log["action"]), ids) == ids
        searched[log["action"], bool(rules)].append(rest)
    # 나머지는 질의로 찾은 것이다. 질의가 같으면 어느 사건에서나 두 문서의 앞뒤가 같다.
    for found in searched.values():
        pairs = {pair for ids in found for pair in combinations(ids, 2)}
        assert not any((second, first) in pairs for first, second in pairs)


def test_answers_fit_the_schema_given_to_the_model(version: Version, made: list[dict[str, Any]]) -> None:
    documents = records.read_documents(version)
    for record in made:
        answer, schema = record["answer"], response_schema(asked_of(record, documents))
        AnalysisResult.model_validate(answer)
        assert "uncertainty" not in answer
        choices = schema["properties"]
        finding = schema["$defs"]["Finding"]["properties"]
        assert answer["incidentId"] in choices["incidentId"]["enum"]
        assert answer["incidentType"] in schema["$defs"]["IncidentType"]["enum"]
        assert answer["templateId"] in choices["templateId"]["enum"]
        assert set(answer["impactScope"]) <= set(choices["impactScope"]["items"]["enum"])
        assert [f["field"] for f in answer["findings"]] == [
            field for field in FIELDS if field in {f["field"] for f in answer["findings"]}
        ]
        assert all(set(f["evidenceIds"]) <= set(finding["evidenceIds"]["items"]["enum"]) for f in answer["findings"])
        # 서버가 스키마의 순서대로 쓰게 하는 이름의 순서와, 학습하는 글의 순서가 같다.
        written = json.loads(records.completion(answer))
        assert list(written) == list(choices)
        assert list(written["findings"][0]) == list(finding)


def test_the_basis_of_the_answer_is_not_given_to_the_model(version: Version, made: list[dict[str, Any]]) -> None:
    documents = records.read_documents(version)
    for record in made:
        changed = copy.deepcopy(record) | {"basis": {}, "group": "", "source": "", "testIds": []}
        assert records.conversation(changed, documents) == records.conversation(record, documents)
        prompt = json.dumps(records.conversation(record, documents)["prompt"], ensure_ascii=False)
        assert not any(id_ in prompt for id_ in record["testIds"])


def test_time_says_nothing_but_the_incident_id(made: list[dict[str, Any]]) -> None:
    """막혔는지나 정상인지에 따라 달라지는 시각이면 그것만 외워도 맞힌다."""
    for record in made:
        log = json.loads(record["request"]["evidence"][0]["content"])
        assert log["occurredAt"] == records.made_up_time(record["request"]["incidentId"])
    assert len({records.made_up_time(str(n))[:7] for n in range(1000)}) == 12


def test_every_reason_excludes_the_incidents_it_describes(incidents: list[Labeled]) -> None:
    excluded = records.reasons_to_exclude(incidents)
    by_reason = {
        reason: [i for i in incidents if reason in excluded[i.case.id]]
        for reason in (records.UNKNOWABLE, records.TWIN, records.HIDDEN, records.SIMILAR, records.HOLDOUT)
    }
    assert all(by_reason.values())
    assert all(4 in i.label["manualReasons"] for i in by_reason[records.UNKNOWABLE])
    assert {i.label["incidentType"] for i in by_reason[records.TWIN]} == {"WEB_ATTACK_BLOCKED"}
    kept = [i for i in incidents if not excluded[i.case.id]]
    assert not any(rule.startswith("932") for i in kept for rule in i.case.rules)
    assert not any(4 in i.label.get("manualReasons", []) for i in kept)


@pytest.mark.parametrize(("old", "new", "added"), [("s1-v2", "s1-v3", "types-v1"), ("s1-v3", "s1-v4", "pairs-v1")])
def test_adding_a_set_leaves_the_earlier_records_as_they_were(old: str, new: str, added: str) -> None:
    """두 판을 견주면 더한 요청의 효과가 나와야 한다. 앞의 사건이 하나라도 달라지면 무엇의 효과인지 모른다."""
    before, after = (read_jsonl(VERSIONS[name].folder / "records.jsonl") for name in (old, new))
    assert [record for record in after if record["source"] != added] == before
    documents = records.read_documents(VERSIONS[new])
    assert all(documents[id_] == item for id_, item in records.read_documents(VERSIONS[old]).items())
    before, after = (read_jsonl(VERSIONS[name].folder / "excluded.jsonl") for name in (old, new))
    assert [row for row in after if row["source"] != added] == before


@pytest.mark.parametrize(
    ("name", "later", "expected"),
    [
        ("s1-v3", types_v1, [False, True]),
        ("s1-v4", types_v1, [False, True, True]),
        ("s1-v4", pairs_v1, [False, False, True]),
    ],
)
def test_a_later_set_does_not_count_toward_earlier_answers(
    monkeypatch: pytest.MonkeyPatch, name: str, later: Any, expected: list[bool]
) -> None:
    """기능 전체가 걸렸는지는 정상 요청을 세어 정한다. 나중에 보낸 것까지 세면 앞의 정답이 바뀔 수 있다."""
    version = VERSIONS[name]
    new = {eval_v1.test_id(item) for item in later.build_items()}
    counted: list[set[str]] = []

    def known(raw: Any, requests: list[Any], decisions: Any) -> Any:
        logged = {id_ for logs in raw.logs.values() for id_ in logs}
        counted.append(new & (logged | {eval_v1.test_id(item) for item in requests}))
        return count(raw, requests, decisions)

    monkeypatch.setattr("build_golden.known", known)
    records.labeled(version, records.read_decisions(version))
    assert [bool(found) for found in counted] == expected


def test_values_like_another_split_of_the_new_types_are_left_out(monkeypatch: pytest.MonkeyPatch) -> None:
    """새 유형의 검증 요청도 다른 분할이다. 비슷한 값을 배우면 검증 점수의 뜻이 없어진다."""
    version = VERSIONS["s1-v3"]
    found, _ = records.labeled(version, records.read_decisions(version))
    new = next(i for i in found if i.source == "types-v1" and i.case.items[0].typed)
    assert records.SIMILAR not in records.reasons_to_exclude(found)[new.case.id]
    copied = replace(new.case.items[0], split="validation")
    monkeypatch.setattr("types_v1.build_items", lambda: [copied])
    assert records.SIMILAR in records.reasons_to_exclude(found)[new.case.id]


@pytest.mark.parametrize(("name", "added"), [("s1-v3", types_v1), ("s1-v4", pairs_v1)])
def test_added_records_come_from_the_training_split_only(name: str, added: Any) -> None:
    made = read_jsonl(VERSIONS[name].folder / "records.jsonl")
    training = {eval_v1.test_id(item) for item in added.build_items() if item.split == "train"}
    source = added.OUT.name
    used = {id_ for record in made if record["source"] == source for id_ in record["testIds"]}
    assert used and used <= training


@pytest.fixture
def sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """고쳐 볼 수 있게 옮겨 둔 새 유형 세트의 기록."""
    folder = tmp_path / "results"
    shutil.copytree(records.TYPES_RAW, folder)
    monkeypatch.setattr(records, "TYPES_RAW", folder)
    return folder


def test_requests_that_look_like_the_holdout_lose_both_runs(sent: Path) -> None:
    """관측에서만 932에 걸리고 차단에서는 다른 규칙이 먼저 막은 요청도 함께 빠져야 한다."""
    version = VERSIONS["s1-v3"]
    decisions = records.read_decisions(version)
    found, _ = records.labeled(version, decisions)
    new = [i.case for i in found if i.source == "types-v1"]
    attack = next(case for case in new if case.label == "attack").test_ids[0]
    bundle = next(case for case in new if len(case.items) > 1)
    benign, *others = bundle.test_ids
    other_split = next(eval_v1.test_id(i) for i in types_v1.build_items() if i.split == "validation")
    rows = [{"testId": id_, "set": "types-v1-train"} for id_ in (attack, benign)]
    rows.append({"testId": other_split, "set": "types-v1-validation"})
    (sent / "rules.json").write_text(json.dumps({"excluded": rows}), encoding="utf-8")

    kept, left_out = records.labeled(version, decisions)
    used = {id_ for i in kept for id_ in i.case.test_ids}
    assert used.isdisjoint({attack, benign})
    assert used >= set(others)
    dropped = [(i.case.mode, reasons) for i, reasons in left_out if i.case.test_ids == [attack]]
    assert dropped == [("observe", [records.HOLDOUT]), ("block", [records.HOLDOUT])]


@pytest.mark.parametrize(
    ("raw", "name"), [(records.TYPES_RAW, "types-v1-train"), (records.PAIRS_RAW, "pairs-v1-train")]
)
def test_the_rules_file_says_what_the_logs_say(raw: Path, name: str) -> None:
    seen = read_logs(raw / "observe" / name)
    hit = [id_ for id_, log in seen.items() if any(r.startswith("932") for r in rules_of(log))]
    assert sorted(records.holdout_requests(raw, name)) == sorted(hit)


def test_records_of_an_unfinished_run_are_not_used(sent: Path) -> None:
    (sent / "rules.json").unlink()
    decisions = records.read_decisions(VERSIONS["s1-v3"])
    with pytest.raises(SystemExit, match=r"rules\.json이 없다"):
        records.labeled(VERSIONS["s1-v3"], decisions)
    records.labeled(VERSIONS["s1-v2"], decisions)


@pytest.mark.parametrize("confirmed", ["false", '"false"'])
def test_unconfirmed_answers_are_not_used(tmp_path: Path, confirmed: str) -> None:
    (tmp_path / "decisions.json").write_text(f'{{"confirmed": {confirmed}}}', encoding="utf-8")
    version = replace(VERSIONS["s1-v2"], folder=tmp_path)
    for command in (records.build, records.prepare, lambda version: records.export(version, tmp_path / "train.jsonl")):
        with pytest.raises(SystemExit, match="확정하지 않은"):
            command(version)


def test_mistaken_decisions_are_not_ignored(version: Version) -> None:
    decisions = records.read_decisions(version)
    with pytest.raises(SystemExit, match="overrides"):
        records.labeled(version, decisions | {"overrides": {"없는 사건": {"manualReasons": [2]}}})
    with pytest.raises(SystemExit, match="excludedRequests"):
        records.labeled(version, decisions | {"excludedRequests": {"없는 요청": ""}})


def test_same_input_with_different_answers_is_found(made: list[dict[str, Any]]) -> None:
    assert records.contradictions(made) == []
    twin = copy.deepcopy(made[0])
    twin["answer"] |= {"incidentId": "twin", "riskLevel": "changed"}
    assert records.contradictions([made[0], twin]) == [[made[0]["answer"]["incidentId"], "twin"]]


@pytest.mark.parametrize(
    ("name", "changed"),
    [("promptVersion", ("prompt_version", lambda: "x")), ("knowledge", ("knowledge_version", lambda _: "x"))],
)
def test_export_stops_when_the_prompt_or_documents_have_changed(
    tmp_path: Path, version: Version, name: str, changed: tuple[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(records, *changed)
    with pytest.raises(SystemExit, match=name):
        records.export(version, tmp_path / "train.jsonl")
    assert not list(tmp_path.iterdir())


def test_export_stops_when_the_folder_is_mixed_up(tmp_path: Path) -> None:
    """한 회차에 두 판을 학습한다. 파일이 섞이면 어느 데이터로 만든 어댑터인지 알 수 없다."""
    one, other = VERSIONS["s1-v2"], VERSIONS["s1-v3"]
    folder = tmp_path / other.folder.name
    shutil.copytree(other.folder, folder)
    mixed = replace(other, folder=folder)
    records.export(mixed, tmp_path / "train.jsonl")
    for name in ("records.jsonl", "documents.jsonl"):
        shutil.copy(one.folder / name, folder / name)
        with pytest.raises(SystemExit, match="files"):
            records.export(mixed, tmp_path / "again.jsonl")
        shutil.copy(other.folder / name, folder / name)
    for name in ("records.jsonl", "documents.jsonl", "manifest.json"):
        shutil.copy(one.folder / name, folder / name)
    with pytest.raises(SystemExit, match="version"):
        records.export(mixed, tmp_path / "again.jsonl")
    assert not (tmp_path / "again.jsonl").exists()


def test_memorizing_scores_are_measured_on_other_groups() -> None:
    def case(label: str, rule: str, group: str) -> Case:
        item = type("Item", (), {"value": "plain text"})()
        return Case("observe", [item], [], "train", group, label, (rule,), "matched")

    # 규칙이 그룹마다 달라, 자기 그룹을 빼면 어느 묶음도 본 적이 없다. 외워서는 맞히지 못해야 한다.
    training = [case("attack", "1", "a"), case("attack", "1", "a"), case("benign", "2", "b")]
    scores = records.shortcuts(training, training)["걸린 규칙 묶음을 외움"]
    assert scores == {"training": 0.5, "validation": 1.0}
