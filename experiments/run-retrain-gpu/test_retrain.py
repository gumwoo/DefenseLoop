import json
import shutil
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
import retrain
from retrain import A4A5, BEFORE, HERE, ROOT, Row

# retrain이 sys.path에 넣은 폴더에서 읽는다. release는 뒤에 둔다. release/ask.py가 probe의 ask.py를 가리지 않게
sys.path.append(str(ROOT / "release"))
import bf16
import build_golden
import tally
from ask import rows
from build_golden import eval_v1
from fake_vllm import FakeVllm, running
from score import load_split

TRUTHS = load_split(ROOT / "eval/golden-v1/main", "validation").incidents
STEPS = 69  # s1-v3의 548건을 8건씩 모으면 epoch마다 69 step이다


def old_groups() -> list[Row]:
    found: list[Row] = retrain.read(ROOT / f"experiments/run-lora-gpu/results/full-{BEFORE}-result.json")["train"][
        "data"
    ]["validation"]
    return found


TRAINED = {BEFORE: 548, "s1-v4": 672}  # validation 그룹을 뺀 레코드. s1-v4는 빠진 짝 세트의 학습 분할 124건을 더한다


def make_run(
    folder: Path, losses: list[float], same_weights: bool = False, version: str = BEFORE, **changes: Any
) -> Path:
    """서버의 학습 폴더를 흉내 낸다. 가중치는 아무 바이트다."""
    train: Row = {
        "settings": {"epochs": retrain.EPOCHS},
        "data": {"version": version, "sha256": "x", "validation": old_groups()},
        "trainedRecords": TRAINED[version],
        "validationLosses": losses,
    }
    for name, value in changes.items():
        part, _, key = name.partition("__")
        if key:
            train[part][key] = value
        else:
            train[part] = value
    folder.mkdir(parents=True)
    (folder / "result.json").write_text(json.dumps({"train": train}), encoding="utf-8")
    for epoch in range(1, retrain.EPOCHS + 1):
        checkpoint = folder / "trainer" / f"checkpoint-{epoch * STEPS}"
        checkpoint.mkdir(parents=True)
        (checkpoint / "adapter_config.json").write_text("{}", encoding="utf-8")
        (checkpoint / "adapter_model.safetensors").write_bytes(b"same" if same_weights else f"epoch {epoch}".encode())
    best = min(range(1, retrain.EPOCHS + 1), key=lambda epoch: losses[epoch])
    shutil.copytree(folder / "trainer" / f"checkpoint-{best * STEPS}", folder / "adapter")
    return folder


LOSSES = [2.0, 1.0, 0.8, 0.7, 0.75, 0.9, 1.1]


def test_the_validation_counts_before_are_the_ones_in_the_design() -> None:
    """README의 표와 2번의 추가 조건에 적은 수를 8단계의 답에서 다시 센다."""
    found = {}
    for model, name in tally.MODELS.items():
        said = retrain.attack_said(A4A5, name, TRUTHS)
        assert said is not None
        found[model] = retrain.tallied(TRUTHS, said)
    assert {model: (c["missedAttacks"], c["rightBenign"], c["missedOutsidePut"]) for model, c in found.items()} == {
        "base": (3, 12, 3),
        "s1-v2": (9, 53, 4),
        "s1-v3": (21, 56, 10),
    }
    assert {(c["attacks"], c["benign"], c["attacksOutsidePut"], c["noAnswer"]) for c in found.values()} == {
        (177, 87, 162, 0)
    }
    attack = [t for t in TRUTHS if t.incident_type.value != retrain.BENIGN]
    assert sum(retrain.bundle_of(t) == retrain.PUT_XSS for t in attack) == 5


def test_no_answer_counts_as_wrong() -> None:
    nothing: dict[str, list[bool | None]] = {t.incident_id: [None, None, None] for t in TRUTHS}
    found = retrain.tallied(TRUTHS, nothing)
    assert (found["missedAttacks"], found["rightBenign"], found["noAnswer"]) == (177, 0, 264)


def test_the_learned_records_and_the_two_baselines() -> None:
    records = bf16.learned(BEFORE)
    old = {row["incidentId"]: bf16.right(row) for row in rows(retrain.OLD_CHANCES)}
    assert len(records) == 517
    assert sum(bf16.by_bundle(records).values()) == 438
    assert sum(old.values()) == 388 and old.keys() == {record["incidentId"] for record in records}


def test_added_records_are_only_the_new_set() -> None:
    more = retrain.added("s1-v4")
    sources = {row["answer"]["incidentId"]: row["source"] for row in rows(ROOT / "training/s1-v4/records.jsonl")}
    assert len(more) == 124
    assert {sources[record["incidentId"]] for record in more} == {"pairs-v1"}


def test_the_inputs_are_the_ones_compared() -> None:
    for name in ("validation.jsonl", "snapshot.txt"):
        assert (HERE / "inputs" / name).read_bytes() == (A4A5 / "inputs" / name).read_bytes()
    new = HERE / "new-requests"
    assert (new / "inputs/snapshot.txt").read_bytes() == (HERE / "inputs/snapshot.txt").read_bytes()
    keys = rows(new / "key.jsonl")
    assert [key["incidentId"] for key in keys] == [row["incidentId"] for row in rows(new / "inputs/validation.jsonl")]
    # 값은 적지 않는다. 라벨은 사람이 확정한 요청의 라벨과 같다.
    assert {tuple(key) for key in keys} == {("incidentId", "set", "label", "wafDecision", "rules", "testIds")}
    labels = {
        eval_v1.test_id(item): item.label
        for module, _ in retrain.NEW_SETS.values()
        for item in module.build_items()
        if item.split == "validation"
    }
    assert all(labels[test_id] == key["label"] for key in keys for test_id in key["testIds"])
    # 사건이 되지 않은 요청은 두 실행 모두에서 어느 규칙에도 걸리지 않은 정상 요청뿐이다(build_golden.cases_of).
    passed = set()
    for name, (module, raw) in retrain.NEW_SETS.items():
        logs = [build_golden.read_logs(raw / mode / f"{name}-validation") for mode in build_golden.MODES]
        ids = [eval_v1.test_id(item) for item in module.build_items() if item.split == "validation"]
        passed |= {id_ for id_ in ids if all(build_golden.decision_of(log[id_]) == "pass" for log in logs)}
    assert labels.keys() - {test_id for key in keys for test_id in key["testIds"]} == passed
    assert {labels[test_id] for test_id in passed} == {"benign"}
    assert (len(keys), len(labels), len(passed)) == (81, 47, 6)
    assert Counter(key["set"] for key in keys).keys() == {"types-v1", "pairs-v1"}


def test_the_chosen_adapter_and_epochs_are_found(tmp_path: Path) -> None:
    run = make_run(tmp_path / "full-s1-v3-x", LOSSES)
    lines = retrain.epochs(BEFORE, run, tmp_path)
    found = retrain.read(tmp_path / "results" / BEFORE / "run.json")
    # 가장 낮은 validation loss는 3번째 epoch이고, 고른 어댑터와 가중치가 같아 한 번만 준다.
    assert found["chosen"]["epoch"] == 3 and found["chosen"]["sameAsEpoch"]
    assert [epoch["folder"] for epoch in found["epochs"]] == [
        str(run / "trainer" / f"checkpoint-{n * STEPS}") for n in range(1, 7)
    ]
    assert lines[0] == f"{BEFORE}={run / 'adapter'}" and len(lines) == 6
    assert f"{BEFORE}={run / 'trainer' / f'checkpoint-{3 * STEPS}'}" not in lines


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"settings": {"epochs": 3}}, "6 epoch"),
        ({"data__version": "s1-v4"}, "s1-v3으로"),
        ({"data__validation": old_groups()[1:]}, "validation set"),
        ({"trainedRecords": 547}, "548건"),
        ({"validationLosses": LOSSES[:4]}, "validation loss"),
    ],
)
def test_a_run_that_is_not_the_design_is_refused(tmp_path: Path, changes: dict[str, Any], message: str) -> None:
    losses = changes.get("validationLosses", LOSSES)
    run = make_run(tmp_path / "run", LOSSES if len(losses) < 7 else losses, **changes)
    with pytest.raises(SystemExit, match=message):
        retrain.epochs(BEFORE, run, tmp_path)


def test_a_missing_epoch_or_adapter_is_refused(tmp_path: Path) -> None:
    run = make_run(tmp_path / "run", LOSSES)
    (run / "adapter" / "adapter_model.safetensors").unlink()
    with pytest.raises(SystemExit, match="어댑터가 없다"):
        retrain.epochs(BEFORE, run, tmp_path)
    shutil.rmtree(run / "trainer" / f"checkpoint-{STEPS}")
    with pytest.raises(SystemExit, match="6개가 아니다"):
        retrain.epochs(BEFORE, run, tmp_path)


def served_like_compared(home: Path, version: str = BEFORE) -> list[str]:
    """8단계와 같은 이미지와 인자로 어댑터를 올린 서버 기록. 이름은 serve.py처럼 가중치에서 만든다."""
    compared = retrain.read(A4A5 / "server.json")
    found = retrain.read(home / "results" / version / "run.json")
    shas = list(dict.fromkeys([found["chosen"]["sha256"], *(epoch["sha256"] for epoch in found["epochs"])]))
    adapters = [{"name": f"a5-{version}-{sha[:12]}", "version": version, "sha256": sha} for sha in shas]
    lora = ["--enable-lora", f"--max-loras={len(adapters)}", "--lora-modules", *(a["name"] for a in adapters)]
    server = {name: compared[name] for name in ("vllmImage", "revision", "gpu")}
    server |= {"fake": True, "flags": [*retrain.base_flags(compared), *lora], "adapters": adapters}
    (home / "server.json").write_text(json.dumps(server), encoding="utf-8")
    return [a["name"] for a in adapters]


@pytest.mark.parametrize("version", [BEFORE, "s1-v4"])
def test_ask_then_judge_with_a_fake_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str) -> None:
    """서버에서 하는 일을 가짜 vLLM으로 끝까지 해 본다. 답은 아무 값이라 판정 결과는 보지 않고 센 것만 본다."""
    home = tmp_path / "home"
    shutil.copytree(HERE / "inputs", home / "inputs")
    for part in ("inputs", "key.jsonl"):
        source = HERE / "new-requests" / part
        (shutil.copytree if source.is_dir() else shutil.copyfile)(source, home / "new-requests" / part)
    run = make_run(tmp_path / "run", LOSSES, same_weights=True, version=version)
    retrain.epochs(version, run, home)
    names = served_like_compared(home, version)
    assert len(names) == 1  # 가중치가 모두 같으면 한 번만 올리고 한 번만 묻는다

    with running(FakeVllm(["Qwen/Qwen3-4B-Instruct-2507", *names])) as fake:
        monkeypatch.setenv("MODEL_URL", fake.url)
        monkeypatch.setenv("MODEL_API_KEY", "test")
        retrain.ask(version, home)
        retrain.ask(version, home)  # 다 물었으면 다시 불러도 묻지 않고 끝난다
        found = retrain.judge(version, home)

        server = retrain.read(home / "server.json")
        server["adapters"][0]["version"] = "s1-v9"
        (home / "server.json").write_text(json.dumps(server), encoding="utf-8")
        with pytest.raises(SystemExit, match="조건이 지금과 다르다"):
            retrain.ask(version, home)

    assert found["learned"]["asked"] == 517 and set(found["learned"]["byEpoch"].values()) == {
        found["learned"]["chosen"]["right"]
    }
    assert found["learned"]["wholeAnswers"]["records"] == 56
    # 가짜 서버로 물은 답은 8단계와 조건이 달라 판정하지 않는다. 나머지 조건은 같다.
    assert found["validation"]["asked"] and found["validation"]["differFromCompared"] == ["fake"]
    assert found["verdict"]["result"] == "판정하지 않는다."
    assert found["validation"]["counts"]["new"]["attacks"] == 177
    keys = rows(home / "new-requests/key.jsonl")
    assert found["newRequests"]["incidents"] == len(keys)
    assert found["verdict"]["result"] != "다 묻지 못했다. 판정하지 않는다."
    assert (home / "results" / version / "verdict.json").exists()
    if version == BEFORE:
        assert "added" not in found
    else:  # 더한 레코드는 고른 어댑터와 epoch마다 묻는다
        assert found["added"]["records"] == 124 and set(found["added"]["byEpoch"]) == {"chosen", *map(str, range(1, 7))}


def verdict_of(
    version: str, missed: int, benign: int, outside: int, side: int = 1, strange: int = 0, whole: int = 56
) -> Row:
    learned = {
        "records": 517,
        "strange": strange,
        "wholeAnswers": {"records": whole, "of": 56, "chanceStandsForAnswer": whole == 56},
        "againstBefore": {"side": side, "result": retrain.AGAINST_BEFORE[side]},
        "againstBundle": {"side": 1, "result": "배움"},
    }
    counts = {"missedAttacks": missed, "rightBenign": benign, "missedOutsidePut": outside}
    validation = {"asked": True, "differFromCompared": [], "counts": {"new": counts}}
    return retrain.verdict(version, {"learned": learned, "validation": validation})


def test_the_verdict_follows_the_design() -> None:
    assert verdict_of(BEFORE, 8, 53, 99)["candidate"]
    assert not verdict_of(BEFORE, 9, 53, 0)["candidate"]
    assert not verdict_of(BEFORE, 8, 52, 0)["candidate"]
    # 2번은 그 지점을 빼고 센 놓친 공격이 10번보다 적어야 한다.
    assert verdict_of("s1-v4", 8, 53, 9)["candidate"]
    assert not verdict_of("s1-v4", 8, 53, 10)["candidate"]
    assert "2번을 학습하기 전에 멈춘다" in verdict_of(BEFORE, 0, 87, 0, side=0)["result"]
    assert "2번을 학습한다" in verdict_of(BEFORE, 20, 0, 0, side=1)["result"]
    assert verdict_of(BEFORE, 0, 87, 0, strange=26)["result"] == "판정하지 않는다."
    # 처음 56건을 끝까지 답하게 하는 것(순서 3)을 다 묻지 못했으면 판정하지 않는다.
    assert verdict_of(BEFORE, 0, 87, 0, whole=55)["result"] == "다 묻지 못했다. 판정하지 않는다."
