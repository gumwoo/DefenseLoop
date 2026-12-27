import copy
import json
import re
from collections import defaultdict
from itertools import combinations
from typing import Any

import build_records as records
import pytest
from build_golden import Case, read_jsonl
from build_records import Labeled
from defenseloop_agent.analysis import FIELDS, messages, response_schema, with_documents
from defenseloop_agent.generated.analysis_request import AnalysisRequest
from defenseloop_agent.generated.analysis_result import AnalysisResult
from defenseloop_agent.knowledge import load
from defenseloop_agent.search import SOURCE, route_matches

RUN = records.ROOT / "experiments" / "run-agent-v1-local" / "inputs"


@pytest.fixture(scope="module")
def made() -> list[dict[str, Any]]:
    return read_jsonl(records.OUT / "records.jsonl")


@pytest.fixture(scope="module")
def incidents() -> list[Labeled]:
    return records.labeled(records.read_decisions())[0]


def asked_of(record: dict[str, Any]) -> AnalysisRequest:
    documents = records.read_documents()
    request = AnalysisRequest.model_validate(record["request"])
    return with_documents(request, [documents[id_] for id_ in record["documentIds"]])


def without_times(asked: AnalysisRequest) -> AnalysisRequest:
    """시각만 지운다. 나머지는 글자까지 견준다."""
    evidence = [
        item.model_copy(update={"content": re.sub(r'"occurredAt": "[^"]*"', '"occurredAt": ""', item.content)})
        for item in asked.evidence
    ]
    return asked.model_copy(update={"evidence": evidence})


def test_messages_are_what_the_agent_sends(made: list[dict[str, Any]]) -> None:
    """시각과 문서의 순서만 빼고, 분석 에이전트를 학습 분할에 돌리려고 만들어 둔 입력과 글자까지 같다."""
    retrieval = json.loads((records.OUT / "retrieval.json").read_text(encoding="utf-8"))
    # 에이전트 실험의 입력을 다른 문서로 다시 만들면 문서는 견줄 수 없다. 로그는 그래도 견준다.
    same_documents = (RUN / "snapshot.txt").read_text(encoding="utf-8").strip() == retrieval["snapshot"]
    sent = {row["incidentId"]: AnalysisRequest.model_validate(row) for row in read_jsonl(RUN / "train.jsonl")}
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
            made_now = asked_of(record if same_documents else record | {"documentIds": []})
            assert messages(without_times(made_now)) == expected
            compared += 1
    assert compared > 0


def test_documents_are_decided_by_the_log_alone(made: list[dict[str, Any]]) -> None:
    """문서나 그 순서가 로그 말고 다른 것에 따라 달라지면, 문서만 보고 정답을 맞힐 수 있다."""
    chunks = {chunk.evidence_id: chunk for chunk in load(records.AGENT / "knowledge")}
    retrieval = json.loads((records.OUT / "retrieval.json").read_text(encoding="utf-8"))
    if records.knowledge_version(chunks.values()) != retrieval["knowledge"]:
        pytest.skip("레코드를 만든 뒤에 지식 문서가 바뀌었다")
    assert all(item.content == chunks[id_].content for id_, item in records.read_documents().items())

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


def test_answers_fit_the_schema_given_to_the_model(made: list[dict[str, Any]]) -> None:
    for record in made:
        answer, schema = record["answer"], response_schema(asked_of(record))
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


def test_the_basis_of_the_answer_is_not_given_to_the_model(made: list[dict[str, Any]]) -> None:
    documents = records.read_documents()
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


def test_unconfirmed_answers_are_not_used(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "decisions.json").write_text('{"confirmed": false}', encoding="utf-8")
    monkeypatch.setattr(records, "OUT", tmp_path)
    with pytest.raises(SystemExit, match="확정하지 않은"):
        records.build()


def test_mistaken_decisions_are_not_ignored() -> None:
    decisions = records.read_decisions()
    with pytest.raises(SystemExit, match="overrides"):
        records.labeled(decisions | {"overrides": {"없는 사건": {"manualReasons": [2]}}})
    with pytest.raises(SystemExit, match="excludedRequests"):
        records.labeled(decisions | {"excludedRequests": {"없는 요청": ""}})


def test_same_input_with_different_answers_is_found(made: list[dict[str, Any]]) -> None:
    assert records.contradictions(made) == []
    twin = copy.deepcopy(made[0])
    twin["answer"] |= {"incidentId": "twin", "riskLevel": "changed"}
    assert records.contradictions([made[0], twin]) == [[made[0]["answer"]["incidentId"], "twin"]]


def test_export_stops_when_the_prompt_has_changed(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(records, "prompt_version", lambda: "prompt-changed")
    with pytest.raises(SystemExit, match="promptVersion"):
        records.export(tmp_path / "train.jsonl")
    assert not list(tmp_path.iterdir())


def test_memorizing_scores_are_measured_on_other_groups() -> None:
    def case(label: str, rule: str, group: str) -> Case:
        item = type("Item", (), {"value": "plain text"})()
        return Case("observe", [item], [], "train", group, label, (rule,), "matched")

    # 규칙이 그룹마다 달라, 자기 그룹을 빼면 어느 묶음도 본 적이 없다. 외워서는 맞히지 못해야 한다.
    training = [case("attack", "1", "a"), case("attack", "1", "a"), case("benign", "2", "b")]
    scores = records.shortcuts(training, training)["걸린 규칙 묶음을 외움"]
    assert scores == {"training": 0.5, "validation": 1.0}
