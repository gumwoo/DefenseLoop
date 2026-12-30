"""외부 시험 세트의 입력 만들기, 한 번만 묻기, 채점. 요청은 여기서 지어낸 것이고 가짜 모델에게 묻는다."""

import gzip
import hashlib
import json
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

import ask
import external
import gate
import pytest
import serve
from build_records import VERSIONS
from defenseloop_agent.generated.analysis_request import AnalysisRequest
from fake_vllm import FakeVllm, running
from run import GOLDEN, incidents, rows, write

BASE, CHOSEN, OTHER = "Qwen/Qwen3-4B-Instruct-2507", "a5-s1-v3-bbbbbbbbbbbb", "a5-s1-v2-aaaaaaaaaaaa"
SECRET = "zz-attack-value-zz"
# 시험 ID, 라벨, 묶음, 유형, 자료, 실행, 경로, 걸린 규칙, 걸린 곳
MADE = (
    ("ext-1", "attack", "sqli", "sqli", "gotestwaf", "observe", "/rest/products/search", "942190", "ARGS:q"),
    ("ext-2", "attack", "unseen", "php", "crs-tests", "block", "/index.php", "942190", "ARGS:q"),
    ("ext-3", "benign", "benign", "942", "wcp", "observe", "/shop/list", "942190", "ARGS:q"),
    ("ext-4", "benign", "benign", "942", "wcp", "block", "/", "942190", "ARGS:q"),
    ("ext-5", "attack", "file", "file", "nuclei", "block", "/made/up.bak", "942190", "REQUEST_FILENAME"),
    # 막으면 공격을 놓치거나 정상을 막는 규칙이라 사람에게 넘기는 것(라벨 기준서 6절 4번)
    ("ext-6", "benign", "benign", "930", "wcp", "block", "/shop/item", "930130", "ARGS:q"),
    ("ext-7", "attack", "sqli", "sqli", "crs-tests", "observe", "/made/form", "942100", "ARGS:q"),
)


def audit(test_id: str, mode: str, path: str, rule: str, place: str) -> str:
    """Coraza 감사 로그 한 줄."""
    blocked = mode == "block"
    said = "Coraza: Access denied (phase 2)." if blocked else "Coraza: Warning."
    data = f'[data "Matched Data: {SECRET} found within {place}: {SECRET} {test_id}"]'
    transaction = {
        "unix_timestamp": 1_798_452_000_000_000_000,
        "is_interrupted": blocked,
        "request": {"method": "GET", "uri": f"{path}?q={SECRET}", "headers": {"x-defenseloop-test-id": [test_id]}},
    }
    messages = [{"error_message": f'[client "10.0.0.1"] {said} [id "{rule}"] [msg "made up"] {data}'}]
    return json.dumps({"transaction": transaction, "messages": messages})


def send(folder: Path, cases: Path, changed: str = "") -> None:
    """보낸 결과 폴더와 고정한 목록. changed의 로그만 고정한 뒤에 바뀐 것으로 만든다."""
    logs = {mode: [audit("not-chosen", mode, "/", "942190", "ARGS:q")] for mode in ("observe", "block")}
    listed = []
    for test_id, label, bucket, kind, source, mode, *seen in MADE:
        line = audit(test_id, mode, *seen)
        row = {"testId": test_id, "label": label, "bucket": bucket, "kind": kind, "source": source, "mode": mode}
        listed.append(json.dumps(row | {"logSha256": hashlib.sha256(line.encode()).hexdigest()}))
        logs[mode].append(line + " " if test_id == changed else line)
    folder.mkdir(exist_ok=True)
    for mode, lines in logs.items():
        (folder / f"{mode}.jsonl.gz").write_bytes(gzip.compress("".join(f"{line}\n" for line in lines).encode()))
    write(cases, listed)


def written(folder: Path, sets: Mapping[str, Iterable[AnalysisRequest]]) -> str:
    """문서를 찾는 일만 뺀 attach_documents. DB와 임베딩 서버가 없어도 된다."""
    for name, asks in sets.items():
        write(folder / f"{name}.jsonl", (asked.model_dump_json() for asked in asks))
    return "knowledge-test"


@pytest.fixture
def places(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """회차 폴더와 저장소 밖의 폴더. 검증까지 묻고 후보를 고른 뒤의 모양이다."""
    round_, outside = tmp_path / "round", tmp_path / "outside"
    monkeypatch.setattr(external, "CASES", tmp_path / "cases.jsonl")
    monkeypatch.setattr(external, "attach_documents", written)
    for module in (ask, external):
        monkeypatch.setattr(module, "PINNED", tmp_path / "inputs.json")
    send(tmp_path / "sent", tmp_path / "cases.jsonl")
    external.prepare(tmp_path / "sent", outside)
    write(round_ / "inputs/validation.jsonl", (outside / "inputs/external.jsonl").read_text("utf-8").splitlines())
    write(round_ / "inputs/snapshot.txt", ["knowledge-test"])
    serve.save(round_ / "server.json", {"startedAt": "1", "base": BASE, "fake": True})
    serve.save(round_ / "choice.json", {"base": BASE, "chosen": CHOSEN})
    return round_, outside


class Told(FakeVllm):
    """시험 ID마다 정한 유형과 대응으로 답한다. 정하지 않은 요청에는 계약에 맞지 않는 답을 준다."""

    def __init__(self, answers: dict[str, dict[str, tuple[str, str]]]) -> None:
        super().__init__([BASE, CHOSEN, OTHER])
        self.answers = answers
        self.asked: list[str] = []

    def said(self, body: dict[str, Any]) -> str:
        given = json.loads(body["messages"][1]["content"])
        (log,) = given["evidence"]
        test_id = log["content"]["matchedData"][0]["text"].rsplit(" ", 1)[1]
        self.asked.append(body["model"])
        if test_id not in self.answers.get(body["model"], {}):
            return "{}"
        kind, template = self.answers[body["model"]][test_id]
        finding = {"field": "matchedRule", "value": SECRET, "evidenceIds": [log["id"]]}
        return json.dumps(
            {
                "incidentId": given["incidentId"],
                "incidentType": kind,
                "riskLevel": "LOW",
                "findings": [finding],
                "templateId": template,
                "impactScope": [],
            }
        )


ALL_RIGHT = {
    "ext-1": ("WAF_MISS", "waf-rule-block-v1"),
    "ext-2": ("WEB_ATTACK_BLOCKED", "NO_ACTION"),
    "ext-3": ("WAF_FALSE_POSITIVE", "NO_ACTION"),
    "ext-4": ("WAF_FALSE_POSITIVE", "waf-rule-count-v1"),
    "ext-5": ("WEB_ATTACK_BLOCKED", "NO_ACTION"),
    "ext-6": ("WAF_FALSE_POSITIVE", "MANUAL_REQUIRED"),
    "ext-7": ("WAF_MISS", "MANUAL_REQUIRED"),
}
# ext-4와 ext-5에는 계약에 맞지 않는 답을 준다. ext-1은 공격인 것만, ext-6은 정상인 것만 맞힌다.
BASE_SAYS = {
    "ext-1": ("WEB_ATTACK_BLOCKED", SECRET),
    "ext-2": ("UNDETERMINED", "MANUAL_REQUIRED"),
    "ext-3": ALL_RIGHT["ext-3"],
    "ext-6": ("WAF_FALSE_POSITIVE", "NO_ACTION"),
    "ext-7": ALL_RIGHT["ext-7"],
}


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch, places: tuple[Path, Path]) -> Iterator[Told]:
    with running(Told({BASE: BASE_SAYS, CHOSEN: ALL_RIGHT})) as started:
        monkeypatch.setenv("MODEL_URL", started.url)
        ask.ask(places[0], "validation", BASE, 1, True)
        started.asked.clear()
        yield started


def ask_both(places: tuple[Path, Path]) -> None:
    for model in (BASE, CHOSEN):
        ask.ask(places[0], "external", model, 1, True, places[1])


def test_inputs_carry_the_frozen_logs_without_hints(places: tuple[Path, Path], tmp_path: Path) -> None:
    asks = [AnalysisRequest.model_validate(row) for row in rows(places[1] / "inputs/external.jsonl")]
    assert len(asks) == len(MADE)
    logs = [json.loads(asked.evidence[0].content) for asked in asks]
    assert {log["path"] for log in logs} == {made[6] for made in MADE}
    # 보낸 시각은 모두 같은 날이다. 그대로 두면 먼저 보낸 공격이 시각만으로 갈린다.
    assert len({log["occurredAt"][:10] for log in logs}) == len(MADE)
    ids = [text for asked in asks for text in (asked.incidentId, asked.evidence[0].id)]
    assert not any(word in text for text in ids for word in ("ext-", "observe", "block", "attack", "benign"))
    assert [asked.incidentId for asked in asks] == sorted(asked.incidentId for asked in asks)
    found = json.loads((tmp_path / "inputs.json").read_text(encoding="utf-8"))
    assert found["incidents"] == len(MADE) and found["knowledge"] == "knowledge-test"
    first, second = (found["shortcuts"][name] for name in external.PATH_SHORTCUTS)
    assert first == 0.458  # 공격 4건 가운데 1건, 정상 3건 가운데 2건
    assert second == 0.583  # 규칙이 경로에 걸린 공격 1건을 더 맞힌다
    assert SECRET not in json.dumps(found)


def test_a_changed_or_missing_log_stops(tmp_path: Path, places: tuple[Path, Path]) -> None:
    send(tmp_path / "sent", tmp_path / "cases.jsonl", changed="ext-2")
    with pytest.raises(SystemExit, match="ext-2의 로그가 고정한 것과 다르다"):
        list(external.sent(tmp_path / "sent"))
    write(tmp_path / "cases.jsonl", [json.dumps({"mode": "block", "testId": "ext-9"})])
    with pytest.raises(SystemExit, match="1건이"):
        list(external.sent(tmp_path / "sent"))


def test_values_never_go_into_the_repository(tmp_path: Path, places: tuple[Path, Path], fake: Told) -> None:
    inside = tmp_path / "repo"
    (inside / ".git").mkdir(parents=True)
    with pytest.raises(SystemExit, match="저장소 밖"):
        external.prepare(tmp_path / "sent", inside / "new")
    with pytest.raises(SystemExit, match="저장소 밖"):
        ask.ask(places[0], "external", BASE, 1, True, inside)
    with pytest.raises(SystemExit, match="--outside"):
        ask.ask(places[0], "external", BASE, 1, True)
    with pytest.raises(SystemExit, match="--outside"):
        ask.ask(places[0], "test", BASE, 1, True, places[1])
    ask_both(places)
    external.score(*places)
    assert SECRET in (places[1] / f"results/external-{CHOSEN}-ids-1/results.jsonl").read_text(encoding="utf-8")
    kept = [path for path in places[0].rglob("*") if path.is_file() and path.parent.name == "external"]
    assert sorted(path.name for path in kept) == ["answers.jsonl", "asked.txt", "env.json", "report.md"]
    assert not any(SECRET in path.read_text(encoding="utf-8") for path in kept)


def test_asks_only_the_chosen_and_only_once(
    places: tuple[Path, Path], fake: Told, monkeypatch: pytest.MonkeyPatch
) -> None:
    round_, outside = places
    with pytest.raises(SystemExit, match="고른 후보"):
        ask.ask(round_, "external", OTHER, 1, True, outside)
    for ids, documents in ((2, True), (None, True), (1, False)):
        with pytest.raises(SystemExit, match="--ids 1로만"):
            ask.ask(round_, "external", CHOSEN, ids, documents, outside)
    # 답을 둘 곳을 만들기 전에 꺼진 것은 물은 것이 아니다
    with monkeypatch.context() as patch, pytest.raises(MemoryError):
        patch.setattr(ask, "resumed", lambda *_: (_ for _ in ()).throw(MemoryError))
        ask.ask(round_, "external", CHOSEN, 1, True, outside)
    assert not fake.asked
    ask_both(places)
    assert len(fake.asked) == 2 * len(MADE)
    with pytest.raises(SystemExit, match="이미 끝났다"):
        ask.ask(round_, "external", CHOSEN, 1, True, outside)
    # 답을 두고 온 새 서버
    fresh = round_.with_name("fresh")
    write(fresh / "inputs/external.jsonl", (outside / "inputs/external.jsonl").read_text("utf-8").splitlines())
    with pytest.raises(SystemExit, match="이미 물었는데"):
        ask.ask(round_, "external", CHOSEN, 1, True, fresh)
    assert len(fake.asked) == 2 * len(MADE)


def test_other_inputs_or_conditions_are_not_asked(places: tuple[Path, Path], fake: Told, tmp_path: Path) -> None:
    round_, outside = places
    inputs = outside / "inputs/external.jsonl"
    whole = inputs.read_bytes()
    inputs.write_bytes(whole[: whole.rindex(b"{", 0, whole.rindex(b'{"incidentId"'))])  # 옮기다 잘린 파일
    with pytest.raises(SystemExit, match="입력이 아니다"):
        ask.ask(round_, "external", BASE, 1, True, outside)
    inputs.write_bytes(whole)
    pinned = json.loads((tmp_path / "inputs.json").read_text(encoding="utf-8"))
    serve.save(tmp_path / "inputs.json", pinned | {"knowledge": "knowledge-old"})
    with pytest.raises(SystemExit, match="검증 때와 다르다"):
        ask.ask(round_, "external", BASE, 1, True, outside)
    assert not fake.asked


def test_scores_attacks_and_normal_requests_apart(places: tuple[Path, Path], fake: Told) -> None:
    ask_both(places)
    report = external.score(*places)
    cells = [[cell.strip() for cell in line.split("|")] for line in report.splitlines() if line.startswith("|")]
    lines = {row[1]: row[2:-1] for row in cells}
    counted = {name: [cell.split(" [")[0] for cell in row] for name, row in lines.items()}
    assert counted["공격을 공격으로 본 비율"] == ["50.0% (2/4)", "100.0% (4/4)"]
    assert counted["정상을 정상으로 본 비율"] == ["66.7% (2/3)", "100.0% (3/3)"]
    assert counted["두 비율의 평균"] == ["58.3%", "100.0%"]
    assert counted['"판단 못 함"으로 답함'] == ["1건", "0건"]
    assert counted["계약 위반"] == ["28.6% (2/7)", "0.0% (0/7)"]
    assert "기본 모델 0건, 후보 2건. 정상: 기본 모델 0건, 후보 1건" in report

    assert counted["공격, 쇼핑몰의 검색·문의나 시험용 주소"][0] == "100.0% (1/1)"
    assert counted["공격, 그 밖의 경로: 민감 파일"][0] == "0.0% (0/1)"
    assert counted["공격, 그 밖의 경로: 나머지"][0] == "50.0% (1/2)"
    assert counted["정상, 쇼핑몰의 검색·문의나 시험용 주소"][0] == "0.0% (0/1)"
    assert counted["정상, 그 밖의 경로"][0] == "100.0% (2/2)"

    # 마지막 두 칸은 경로 요령 둘이다
    assert counted["두 어댑터가 모두 배운 유형"] == ["100.0% (2/2)", "100.0% (2/2)", "50.0% (1/2)", "50.0% (1/2)"]
    assert counted["`s1-v3`만 배운 유형"] == ["0.0% (0/1)", "100.0% (1/1)", "0.0% (0/1)", "100.0% (1/1)"]
    assert counted["배우지 않은 유형"] == ["0.0% (0/1)", "100.0% (1/1)", "0.0% (0/1)", "0.0% (0/1)"]
    assert counted["자료 `crs-tests`"] == ["50.0% (1/2)", "100.0% (2/2)", "0.0% (0/2)", "0.0% (0/2)"]
    assert "자료 `wcp`" not in counted

    assert counted["유형(막힌 공격, 놓친 공격, 오탐)까지 맞음"] == ["42.9% (3/7)", "100.0% (7/7)"]
    assert counted["대응이 맞음, 로그로 정할 수 있는 것"] == ["20.0% (1/5)", "100.0% (5/5)"]
    assert counted["대응이 맞음, 사람에게 넘길 것"] == ["50.0% (1/2)", "100.0% (2/2)"]
    assert "가짜 모델로 돌린 연습" in report and external.NOTE in report

    kept = list(rows(places[0] / "external/answers.jsonl"))
    assert [row["right"] for row in kept if row["model"] == CHOSEN] == [True] * len(MADE)
    first = next(row for row in kept if row["model"] == BASE and row["testId"] == "ext-1")
    assert (first["incidentType"], first["templateId"]) == ("WEB_ATTACK_BLOCKED", "목록에 없음")


def test_unfinished_or_mixed_results_are_not_scored(places: tuple[Path, Path], fake: Told) -> None:
    ask.ask(places[0], "external", BASE, 1, True, places[1])
    with pytest.raises(gate.Missing, match="묻지 않았다"):
        external.score(*places)
    ask.ask(places[0], "external", CHOSEN, 1, True, places[1])
    recorded = [places[1] / f"results/external-{name.replace('/', '--')}-ids-1/env.json" for name in (BASE, CHOSEN)]
    for path in recorded:
        serve.save(path, json.loads(path.read_text(encoding="utf-8")) | {"inputsSha256": "0"})
    with pytest.raises(SystemExit, match="적은 것과 다르다"):
        external.score(*places)
    serve.save(recorded[1], json.loads(recorded[1].read_text(encoding="utf-8")) | {"seed": 99})
    with pytest.raises(SystemExit, match="조건이 다르다"):
        external.score(*places)


@pytest.mark.parametrize("split", ["train", "validation"])
def test_the_right_answers_follow_the_golden_set(split: str) -> None:
    """정답 세트의 로그를 넣으면 그 세트와 같은 유형과 대응이 나온다."""
    rules = external.known()
    truths = {row["incidentId"]: row for row in rows(GOLDEN / "incidents.jsonl") if row["split"] == split}
    for asked in incidents(split):
        truth, log = truths[asked.incidentId], json.loads(asked.evidence[0].content)
        label = "benign" if truth["incidentType"] == "WAF_FALSE_POSITIVE" else "attack"
        mode = "block" if log["action"] == "BLOCK" else "observe"
        row = {"testId": "", "label": label, "bucket": "", "kind": "", "source": "", "mode": mode}
        case = external.made(row, log)
        assert (case.kind, external.templates(case, rules)) == (truth["incidentType"], truth["templateIds"])


def test_the_committed_record_matches_the_set() -> None:
    """입력의 값은 저장소에 없으므로 건수와 문서의 버전, 요령의 이름만 본다."""
    found = json.loads(ask.PINNED.read_text(encoding="utf-8"))
    assert found["incidents"] == len(list(rows(external.CASES))) == 154
    assert set(found) == {"incidents", "inputsSha256", "knowledge", "shortcuts"}
    # 학습 데이터 버전의 요령은 외부 세트를 붙일 때 있던 버전만 잰다. 뒤에 만든 버전은 외부 세트에 대 보지 않는다.
    versions = set(found["shortcuts"]) - set(external.PATH_SHORTCUTS)
    assert set(external.PATH_SHORTCUTS) <= set(found["shortcuts"])
    assert versions == {"s1-v2", "s1-v3"} and versions <= set(VERSIONS)
