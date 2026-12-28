"""가짜 모델로 비교, 후보 고르기, 게이트, 전환, 되돌리기를 차례로 돌린다. 정답은 여기서 지어낸 사건이다."""

import json
import random
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import ask
import gate
import pytest
import serve
from defenseloop_agent import server
from defenseloop_agent.generated.analysis_failure import Reason
from defenseloop_agent.generated.analysis_request import AnalysisRequest
from defenseloop_agent.model import NoAnswer
from defenseloop_agent.server import Failed
from fake_vllm import FakeVllm, running
from gate import EXIT, FAIL, PASS, UNKNOWN
from run import answered, question, rows, write

BASE = "Qwen/Qwen3-4B-Instruct-2507"
V2, V3 = "a5-s1-v2-aaaaaaaaaaaa", "a5-s1-v3-bbbbbbbbbbbb"
MANUAL = "MANUAL_REQUIRED"
FAMILIES = ("cmdi", "배송지·결제수단")


# 막을 공격, 막힌 정상 요청, 사람에게 넘길 공격. 라벨 기준서의 규칙(eval/golden.py)을 지킨다.
KINDS: tuple[dict[str, Any], ...] = (
    {
        "incidentType": "WAF_MISS",
        "findings": {
            "assetExposed": "exposed",
            "matchedRule": "942100",
            "wafDecision": "matched",
            "appImpact": "none",
            "mitigationVerified": "false",
        },
        "templateIds": ["waf-rule-block-v1"],
        "uncertainty": "LOW",
    },
    {
        "incidentType": "WAF_FALSE_POSITIVE",
        "findings": {
            "assetExposed": "exposed",
            "matchedRule": "942100",
            "wafDecision": "content",
            "blockScope": "input",
            "coreFlow": "false",
        },
        "templateIds": ["waf-rule-count-v1"],
        "uncertainty": "LOW",
    },
    {
        "incidentType": "WAF_MISS",
        "findings": {
            "assetExposed": "exposed",
            "matchedRule": "none",
            "wafDecision": "pass",
            "appImpact": "unknown",
            "mitigationVerified": "false",
        },
        "templateIds": [MANUAL],
        "manualReasons": [1, 3],
        "uncertainty": "HIGH",
    },
)


def truth(split: str, number: int, family: str | None) -> dict[str, Any]:
    name = f"{split}-{family or ''}{number}"
    return {
        "incidentId": name,
        "split": split,
        "holdoutFamily": family,
        "group": f"{split}-{family}-{number // 2}",
        "evidenceIds": [f"ev-waf-{name}"],
        "riskLevel": "MEDIUM",
        "impactScope": ["asset-juice-shop"],
        "humanLabels": ["templateIds", "impactScope"],
    } | KINDS[number % 3]


class Scripted(FakeVllm):
    """사건마다 정답을 알고, 모델마다 정한 사건만 맞힌다. 사건은 로그의 path로 알아본다."""

    def __init__(self, models: list[str], golden: dict[str, dict[str, Any]]) -> None:
        super().__init__(models)
        self.golden = golden
        self.wrong: dict[str, set[str]] = {}
        self.asked: list[tuple[str, str]] = []

    def said(self, body: dict[str, Any]) -> str:
        schema = body["response_format"]["json_schema"]["schema"]
        if schema["properties"]["templateId"]["enum"][0] == "schema-probe":
            return super().said(body)
        given = json.loads(body["messages"][1]["content"])
        (log,) = [e for e in given["evidence"] if e["source"] == "WAF_LOG"]
        name = log["content"]["path"]
        if name not in self.golden:
            return super().said(body)
        self.asked.append((body["model"], name))
        right, missed = self.golden[name], name in self.wrong.get(body["model"], set())
        return json.dumps(
            {
                "incidentId": given["incidentId"],
                "incidentType": right["incidentType"],
                "riskLevel": right["riskLevel"],
                "findings": [
                    {"field": f, "value": v, "evidenceIds": [log["id"]]} for f, v in right["findings"].items()
                ],
                "templateId": "waf-rule-count-v1" if missed else right["templateIds"][0],
                "impactScope": right["impactScope"],
            },
            ensure_ascii=False,
        )


@pytest.fixture(scope="module")
def golden(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("golden")
    incidents = [truth(split, n, None) for split, count in (("validation", 12), ("test", 60)) for n in range(count)]
    incidents += [truth("holdout", n, family) for family in FAMILIES for n in range(30)]
    write(folder / "incidents.jsonl", (json.dumps(row, ensure_ascii=False) for row in incidents))
    write(folder / "manifest.json", ['{"version": "test-v1", "labelGuideVersion": "test"}'])
    return folder


def scripted(golden: Path) -> Scripted:
    return Scripted([BASE, V2, V3], {row["incidentId"]: row for row in rows(golden / "incidents.jsonl")})


@pytest.fixture
def fake(golden: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Scripted]:
    with running(scripted(golden)) as started:
        monkeypatch.setenv("MODEL_URL", started.url)
        yield started


def new_round(folder: Path, golden: Path) -> Path:
    """묻기 전의 회차 폴더. 서버 기록과 점검 결과는 release/serve.py가 남기는 모양이다."""
    split = {name: list[str]() for name in ask.GOLDEN_SPLITS}
    for row in rows(golden / "incidents.jsonl"):
        log = {"method": "POST", "path": row["incidentId"], "action": "ALLOW", "stoppedBy": None, "matchedRules": []}
        given = AnalysisRequest.model_validate(
            {
                "incidentId": row["incidentId"],
                "assets": ["asset-juice-shop"],
                "templates": ["waf-rule-block-v1", "waf-rule-count-v1", "NO_ACTION", MANUAL],
                "evidence": [{"id": row["evidenceIds"][0], "source": "WAF_LOG", "content": json.dumps(log)}],
            }
        )
        split[row["split"]].append(given.model_dump_json())
    for name, lines in split.items():
        write(folder / f"inputs/{name}.jsonl", lines)
    write(folder / "inputs/snapshot.txt", ["knowledge-test"])
    found = serve.manifest()
    images = {
        "fake": False,
        "vllmImage": found["vllm"],
        "gatewayImage": found["gateway"],
        "gatewayConfigSha256": serve.sha256(serve.OVERLAY / "model-gateway.conf"),
    }
    adapters = [{"name": name, "version": name[3:8], "sha256": "0"} for name in (V2, V3)]
    serve.save(folder / "server.json", {"startedAt": "1", "base": BASE, "adapters": adapters} | images)
    serve.save(folder / "exposure.json", {"exitCode": 0, "output": ["실패 0건 / 점검 700건"]} | images)
    return folder


@pytest.fixture
def round_(tmp_path: Path, golden: Path) -> Path:
    return new_round(tmp_path / "round", golden)


@pytest.fixture(scope="module")
def finished(golden: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """비교를 끝까지 한 회차. 기본 모델이 많이 틀려 후보가 통과한다. 묻는 데 오래 걸려 한 번만 만들고 복사해 쓴다."""
    folder = new_round(tmp_path_factory.mktemp("finished") / "round", golden)
    with running(scripted(golden)) as fake, pytest.MonkeyPatch.context() as patch:
        patch.setenv("MODEL_URL", fake.url)
        fake.wrong = {BASE: set(fake.golden), V2: {f"validation-{n}" for n in range(6)}}
        ask.check([BASE, V2, V3])
        validated(folder)
        gate.choose(folder, golden)
        asked_once(folder, json.loads((folder / "choice.json").read_text(encoding="utf-8"))["chosen"])
        assert not [name for model, name in fake.asked if model == V2 and not name.startswith("validation")]
    return folder


@pytest.fixture
def copied(finished: Path, tmp_path: Path) -> Path:
    return shutil.copytree(finished, tmp_path / "round")


def validated(folder: Path) -> None:
    for ids in ask.SETS:
        for model in (BASE, V2, V3):
            ask.ask(folder, "validation", model, ids, True)


def asked_once(folder: Path, chosen: str) -> None:
    for split in ask.ONCE:
        for model in (BASE, chosen):
            ask.ask(folder, split, model, ask.SETS[0], True)


def states(folder: Path, golden: Path) -> dict[str, str]:
    return {condition.name: condition.state for condition in gate.judged(folder, golden)[0]}


def test_a_better_adapter_passes(copied: Path, golden: Path) -> None:
    assert json.loads((copied / "choice.json").read_text(encoding="utf-8"))["chosen"] == V3
    assert gate.judge(copied, golden) == PASS
    assert "고른 후보로 바꿀 수 있다" in (copied / "gate.md").read_text(encoding="utf-8")


def test_switches_and_rolls_back(fake: Scripted, round_: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """에이전트의 MODEL_NAME만 바꾼다. 응답의 model은 control-plane이 model_call에 적는 값이다."""
    monkeypatch.setenv("KNOWLEDGE_SEARCH", "off")
    monkeypatch.setenv("MODEL_MAX_INPUT_CHARS", "50000")
    incident = next((round_ / "inputs/validation.jsonl").open(encoding="utf-8")).encode()

    def agent(name: str) -> server.Agent:
        monkeypatch.setenv("MODEL_NAME", name)
        return server.configured()

    assert agent(BASE).answer(incident).model == BASE
    ask.check([V3])
    assert agent(V3).answer(incident).model == V3
    with pytest.raises(SystemExit, match="올라와 있지 않다"):
        ask.check(["a5-s1-v3-typo"])
    with pytest.raises(Failed) as failed:
        agent("a5-s1-v3-typo").answer(incident)
    assert failed.value.reason == Reason.MODEL_REJECTED_SETTINGS
    assert agent(BASE).answer(incident).model == BASE


def test_held_out_splits_wait_for_the_choice(fake: Scripted, copied: Path, golden: Path) -> None:
    for out in (copied / "results").glob("test-*"):
        shutil.rmtree(out)
    choice = (copied / "choice.json").rename(copied / "kept.json")
    with pytest.raises(SystemExit, match="고르기 전에는"):
        ask.ask(copied, "test", BASE, 1, True)
    choice.rename(copied / "choice.json")
    with pytest.raises(SystemExit, match="다시 고르지 않는다"):
        gate.choose(copied, golden)
    with pytest.raises(SystemExit, match="고른 후보"):
        ask.ask(copied, "test", V2, 1, True)
    with pytest.raises(SystemExit, match="--ids 1로만"):
        ask.ask(copied, "test", V3, 2, True)
    with pytest.raises(SystemExit, match="--ids 1로만"):
        ask.ask(copied, "test", V3, 1, False)
    assert not fake.asked
    ask.ask(copied, "test", V3, 1, True)
    with pytest.raises(SystemExit, match="이미 끝났다"):
        ask.ask(copied, "test", V3, 1, True)
    assert len(fake.asked) == 60


@pytest.mark.parametrize("server", [{"flags": ["--max-loras=1"]}, {"gpu": "다른 GPU"}, {"adapters": []}])
def test_held_out_splits_are_not_spent_on_another_server(fake: Scripted, copied: Path, server: dict[str, Any]) -> None:
    shutil.rmtree(ask.results(copied, "test", BASE, 1))
    change(copied / "server.json", **server)

    with pytest.raises(SystemExit, match="검증 때와 다르다"):
        ask.ask(copied, "test", BASE, 1, True)
    assert not fake.asked


def test_a_restarted_server_goes_on(fake: Scripted, copied: Path) -> None:
    shutil.rmtree(ask.results(copied, "test", BASE, 1))
    change(copied / "server.json", startedAt="2", startSeconds=99, driver="다른 드라이버")

    ask.ask(copied, "test", BASE, 1, True)

    assert gate.on_one_server(copied, BASE, [V2, V3], V3).state == PASS


def test_goes_on_from_where_the_server_stopped(fake: Scripted, round_: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    whole = ask.results(round_, "validation", BASE, 1)
    ask.ask(round_, "validation", BASE, 1, True)
    expected = (whole / "results.jsonl").read_bytes()
    env = json.loads((whole / "env.json").read_text(encoding="utf-8"))
    env.pop("calls")
    write(whole / "env.json", [json.dumps(env)])
    for name in ("results.jsonl", "calls.jsonl"):
        lines = (whole / name).read_text(encoding="utf-8").splitlines(keepends=True)
        kept = "".join(lines[:5]) + (lines[5][:20] if name == "calls.jsonl" else lines[5])
        (whole / name).write_text(kept, encoding="utf-8", newline="\n")
    fake.asked.clear()

    ask.ask(round_, "validation", BASE, 1, True)

    assert len(fake.asked) == 12 - 5
    assert (whole / "results.jsonl").read_bytes() == expected
    assert len(list(rows(whole / "calls.jsonl"))) == 12


def test_does_not_mix_answers_from_different_settings(fake: Scripted, round_: Path) -> None:
    out = ask.results(round_, "validation", BASE, 1)
    ask.ask(round_, "validation", BASE, 1, True)
    env = json.loads((out / "env.json").read_text(encoding="utf-8")) | {"promptVersion": "prompt-old"}
    env.pop("calls")
    write(out / "env.json", [json.dumps(env)])

    with pytest.raises(SystemExit, match="조건이 지금과 다르다"):
        ask.ask(round_, "validation", BASE, 1, True)


def test_a_dead_server_is_not_a_wrong_answer(fake: Scripted, round_: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = answered

    def dies(model: Any, asked: Any) -> Any:
        if len(fake.asked) == 3:
            raise NoAnswer("ConnectionRefusedError")
        return real(model, asked)

    monkeypatch.setattr(ask, "answered", dies)
    with pytest.raises(SystemExit, match="4번째부터"):
        ask.ask(round_, "validation", BASE, 1, True)

    monkeypatch.setattr(ask, "answered", real)
    ask.ask(round_, "validation", BASE, 1, True)
    answers = list(rows(ask.results(round_, "validation", BASE, 1) / "results.jsonl"))
    assert len(answers) == 12 and all(row["output"] for row in answers)


def test_check_notices_a_server_that_ignores_the_schema(
    fake: Scripted, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(Scripted, "said", lambda self, body: "{}")

    with pytest.raises(SystemExit):
        ask.check([BASE])

    printed = capsys.readouterr().out
    assert "계약에 맞지 않음" in printed and "강제하지 않음" in printed


@pytest.mark.parametrize(
    ("change", "state"),
    [
        ({"exitCode": 1}, FAIL),
        ({"exitCode": 2}, UNKNOWN),
        ({"gatewayConfigSha256": "old"}, UNKNOWN),
        (None, UNKNOWN),
    ],
)
def test_exposure_that_was_not_checked_does_not_pass(copied: Path, change: dict[str, Any] | None, state: str) -> None:
    path = copied / "exposure.json"
    assert gate.not_exposed(copied, BASE).state == PASS
    if change is None:
        path.unlink()
    else:
        serve.save(path, json.loads(path.read_text(encoding="utf-8")) | change)

    assert gate.not_exposed(copied, BASE).state == state


def change(path: Path, **values: Any) -> None:
    write(path, [json.dumps(json.loads(path.read_text(encoding="utf-8")) | values)])


def cut(path: Path, kept: int) -> None:
    write(path, path.read_text(encoding="utf-8").splitlines()[:kept])


def test_a_model_that_did_not_get_better_fails(copied: Path, golden: Path) -> None:
    for split in ask.ONCE:
        base, new = (ask.results(copied, split, model, 1) / "results.jsonl" for model in (BASE, V3))
        shutil.copy(new, base)

    assert states(copied, golden) == {
        "정해 둔 규칙으로 고른 후보": PASS,
        "고정 테스트의 채택 조건": FAIL,
        "hold-out의 채택 조건": FAIL,
        "실제 모델에게 같은 조건으로 물음": PASS,
        "물은 모델이 답함": PASS,
        "노출 경로 점검": PASS,
    }


@pytest.mark.parametrize("name", ["results.jsonl", "calls.jsonl"])
@pytest.mark.parametrize("kept", [None, 0, 3, 59])
def test_results_with_lost_lines_are_not_judged(copied: Path, golden: Path, name: str, kept: int | None) -> None:
    out = ask.results(copied, "test", V3, 1)
    if kept is None:
        (out / name).unlink()
    else:
        cut(out / name, kept)

    assert gate.answered_by_the_asked(copied, BASE, [V2, V3], V3).state == UNKNOWN
    with pytest.raises(gate.Missing):
        gate.compare(copied, golden, "test", BASE, V3)


def test_results_that_miss_an_incident_are_not_judged(copied: Path, golden: Path) -> None:
    out = ask.results(copied, "test", V3, 1)
    for name in ("results.jsonl", "calls.jsonl"):
        cut(out / name, 59)
    change(out / "env.json", calls={"asked": 59})

    with pytest.raises(gate.Missing, match="정답 세트와 다르다"):
        gate.compare(copied, golden, "test", BASE, V3)


def test_missing_records_are_not_a_pass(copied: Path, golden: Path) -> None:
    (copied / "gate.md").write_text("# 릴리스 게이트: 통과", encoding="utf-8")
    cut(ask.results(copied, "test", V3, 1) / "results.jsonl", 50)
    shutil.rmtree(ask.results(copied, "holdout", V3, 1))

    assert EXIT[gate.judge(copied, golden)] == 2
    assert (copied / "gate.md").read_text(encoding="utf-8").startswith("# 릴리스 게이트: 확인하지 못함")

    (copied / "choice.json").unlink()
    assert states(copied, golden) == {"정해 둔 규칙으로 고른 후보": UNKNOWN}


@pytest.mark.parametrize(
    ("outs", "values"),
    [
        ([("validation", V2, 3)], {"server": {"fake": True}}),
        ([("holdout", BASE, 1), ("holdout", V3, 1)], {"server": {"fake": True}}),
        ([("holdout", BASE, 1), ("holdout", V3, 1)], {"maxTokens": 1}),
        ([("test", BASE, 1), ("test", V3, 1)], {"promptVersion": "prompt-old"}),
        ([("test", BASE, 1)], {"server": None}),
    ],
)
def test_the_whole_round_is_asked_under_one_condition(
    copied: Path, outs: list[tuple[str, str, int]], values: dict[str, Any]
) -> None:
    assert gate.on_one_server(copied, BASE, [V2, V3], V3).state == PASS
    for split, model, ids in outs:
        change(ask.results(copied, split, model, ids) / "env.json", **values)

    assert gate.on_one_server(copied, BASE, [V2, V3], V3).state == UNKNOWN


def test_a_rehearsal_never_passes(copied: Path) -> None:
    for env in (copied / "results").glob("*/env.json"):
        env.write_text(env.read_text(encoding="utf-8").replace('"fake": false', '"fake": true'), encoding="utf-8")

    found = gate.on_one_server(copied, BASE, [V2, V3], V3)

    assert (found.state, found.reason) == (UNKNOWN, "가짜 서버거나 서버 기록이 없다")


def test_an_answer_from_another_model_fails(copied: Path) -> None:
    calls = ask.results(copied, "test", V3, 1) / "calls.jsonl"
    calls.write_text(calls.read_text(encoding="utf-8").replace(V3, BASE, 1), encoding="utf-8")

    assert gate.answered_by_the_asked(copied, BASE, [V2, V3], V3).state == FAIL


def test_validation_answers_from_another_model_fail(copied: Path) -> None:
    calls = ask.results(copied, "validation", V2, 2) / "calls.jsonl"
    calls.write_text(calls.read_text(encoding="utf-8").replace(V2, BASE), encoding="utf-8")

    assert gate.answered_by_the_asked(copied, BASE, [V2, V3], V3).state == FAIL


def test_a_copied_set_is_not_another_set(copied: Path) -> None:
    first, second = (ask.results(copied, "validation", V3, ids) for ids in (1, 2))
    shutil.rmtree(second)
    shutil.copytree(first, second)

    assert gate.on_one_server(copied, BASE, [V2, V3], V3).state == UNKNOWN


@pytest.mark.parametrize("broken", ['{"base": ', '{"base": "x", "chosen": "y"}', "[]"])
def test_broken_records_are_not_a_pass(copied: Path, golden: Path, broken: str) -> None:
    (copied / "choice.json").write_text(broken, encoding="utf-8")

    assert gate.judge(copied, golden) == UNKNOWN
    assert "확인하지 못함" in (copied / "gate.md").read_text(encoding="utf-8")


def test_incidents_only_one_model_refused_are_not_compared(copied: Path) -> None:
    calls = ask.results(copied, "test", BASE, 1) / "calls.jsonl"
    first, *rest = rows(calls)
    write(calls, (json.dumps(row) for row in ({"incidentId": first["incidentId"], "error": "HTTP 400"}, *rest)))

    assert gate.answered_by_the_asked(copied, BASE, [V2, V3], V3).state == UNKNOWN


def test_different_conditions_are_not_compared(copied: Path, golden: Path) -> None:
    env = ask.results(copied, "test", V3, 1) / "env.json"
    write(env, [json.dumps(json.loads(env.read_text(encoding="utf-8")) | {"maxTokens": 1})])

    with pytest.raises(gate.Missing, match="maxTokens"):
        gate.compare(copied, golden, "test", BASE, V3)


def test_a_hand_written_choice_fails(copied: Path, golden: Path) -> None:
    kept = json.loads((copied / "choice.json").read_text(encoding="utf-8"))
    write(copied / "choice.json", [json.dumps(kept | {"chosen": V2})])

    assert gate.chosen_by_the_rule(copied, golden).state == FAIL


def test_new_ids_are_the_ones_the_local_run_used() -> None:
    """떼어 낸 함수가 전과 같은 ID를 만드는지, 저장해 둔 기록과 견준다."""
    pick = random.Random(1)
    asks = [question(AnalysisRequest.model_validate(row), True, pick) for row in rows(ask.SAMPLE)]
    calls = rows(ask.LOCAL / "results/validation-uncertainty-dropped-ids-1/calls.jsonl")
    assert [list(q.names) for q in asks] == [call["askedAs"] for call in calls]
