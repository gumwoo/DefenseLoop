import copy
import json
import math
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

import build_records
import pytest
import train_lora as lora
from build_golden import read_jsonl

PEFT_CONFIG = {
    "r": 16,
    "lora_alpha": 32,
    "bias": "none",
    "modules_to_save": None,
    "use_dora": False,
    "init_lora_weights": True,
    "target_modules": ["v_proj", "q_proj", "k_proj", "o_proj", "up_proj", "gate_proj", "down_proj"],
}


def records_of(version: str) -> list[dict[str, Any]]:
    return read_jsonl(build_records.VERSIONS[version].folder / "records.jsonl")


@pytest.fixture(scope="module", params=build_records.VERSIONS)
def version(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture(scope="module")
def exported(version: str) -> list[dict[str, Any]]:
    documents = build_records.read_documents(build_records.VERSIONS[version])
    return [build_records.conversation(record, documents) for record in records_of(version)]


def test_choose_takes_the_longest_and_every_kind_of_answer(exported: list[dict[str, Any]]) -> None:
    lengths = [sum(len(m["content"]) for m in r["prompt"] + r["completion"]) for r in exported]
    chosen = lora.choose(exported, lengths, lora.RECORDS)
    assert len(set(chosen)) == lora.RECORDS
    assert lengths[chosen[0]] == max(lengths)
    assert {lora.kind(exported[i]) for i in chosen} == {lora.kind(record) for record in exported}


def test_choose_stops_when_records_run_out(exported: list[dict[str, Any]]) -> None:
    assert sorted(lora.choose(exported[:3], [1, 3, 2], 8)) == [0, 1, 2]


def test_answer_only_catches_cut_and_unmasked_rows() -> None:
    tokens = ([1, 2, 3], [1, 2, 3, 4, 5])
    row = {"input_ids": [1, 2, 3, 4, 5], "labels": [-100, -100, -100, 4, 5]}
    assert lora.answer_only(row, tokens)
    assert not lora.answer_only({**row, "labels": [1, 2, 3, 4, 5]}, tokens)
    assert not lora.answer_only({"input_ids": [1, 2, 3, 4], "labels": [-100, -100, -100, 4]}, tokens)
    assert not lora.answer_only(row, ([1, 2, 9], tokens[1]))


@pytest.mark.parametrize(
    "change",
    [
        {"r": 32},
        {"bias": "all"},
        {"modules_to_save": ["lm_head"]},
        {"use_dora": True},
        {"init_lora_weights": "pissa"},
        {"target_modules": ["q_proj"]},
    ],
)
def test_adapter_problems(change: dict[str, Any]) -> None:
    assert lora.adapter_problems(PEFT_CONFIG) == []
    assert len(lora.adapter_problems({**PEFT_CONFIG, **change})) == 1


@pytest.fixture(scope="module")
def source(version: str) -> list[dict[str, Any]]:
    return records_of(version)


def test_groups_come_from_the_records_that_were_exported(
    version: str, exported: list[dict[str, Any]], source: list[dict[str, Any]]
) -> None:
    assert lora.groups_of(exported, source) == [record["group"] for record in source]
    changed = copy.deepcopy(source)
    changed[-1]["answer"]["riskLevel"] = "?"
    others = [records_of(name) for name in build_records.VERSIONS if name != version]
    for other in (source[1:], changed, *others):
        with pytest.raises(SystemExit):
            lora.groups_of(exported, other)


def test_hold_out_keeps_groups_together_and_covers_every_response(source: list[dict[str, Any]]) -> None:
    groups = [record["group"] for record in source]
    held = lora.hold_out(groups, groups)
    assert {groups[i] for i in held}.isdisjoint(groups[i] for i in range(len(groups)) if i not in held)
    assert len(groups) * lora.VALIDATION_SHARE * 0.8 <= len(held) <= round(len(groups) * lora.VALIDATION_SHARE)
    # 검증용에 없는 대응이 있으면 그 대응을 못 배워도 검증 손실로는 모른다.
    assert {source[i]["answer"]["templateId"] for i in held} == {record["answer"]["templateId"] for record in source}


def test_hold_out_does_not_depend_on_the_order() -> None:
    groups = [name for name, size in (("a", 3), ("b", 5), ("c", 2), ("d", 40)) for _ in range(size)]
    held = Counter(groups[i] for i in lora.hold_out(groups, groups))
    groups.reverse()
    assert held and Counter(groups[i] for i in lora.hold_out(groups, groups)) == held


def test_hold_out_does_not_change_when_records_are_added() -> None:
    base = [name for name, size in (("a", 3), ("b", 5), ("c", 2), ("d", 40)) for _ in range(size)]
    held = lora.hold_out(base, base)
    assert held and lora.hold_out([*base, *["e"] * 30], base) == held


def test_validation_records_are_the_ones_of_the_last_round() -> None:
    """지난 s1-v3 학습이 뗀 61건과 같다(experiments/run-lora-gpu/results/full-s1-v3-result.json)."""
    result = Path(__file__).parents[1] / "experiments" / "run-lora-gpu" / "results" / "full-s1-v3-result.json"
    before = json.loads(result.read_text(encoding="utf-8"))["train"]["data"]["validation"]
    groups = [row["group"] for row in lora.read_records(lora.VALIDATION_FROM)]
    held = Counter(groups[i] for i in lora.hold_out(groups, groups))
    assert held == {row["group"]: row["records"] for row in before} and held.total() == 61


def passing() -> tuple[dict[str, Any], dict[str, Any]]:
    steps = lora.RECORDS * lora.CHECK.epochs
    learned = {"logprobs": [-0.1, -0.2], "text": "{}"}
    trained = {
        "settings": {"epochs": lora.CHECK.epochs, "accumulation": lora.CHECK.accumulation},
        "data": {"used": lora.RECORDS},
        "validationLosses": [],
        "trainedRecords": lora.RECORDS,
        "answerOnly": True,
        "onlyLora": True,
        "losses": [1.0] * lora.RECORDS + [0.4] * (steps - lora.RECORDS),
        "gradNorms": [1.0] * steps,
        "memory": {"vramReservedPeakGB": 3.0},
        "environment": {"vramFreeGB": 5.0},
        "adapterProblems": [],
        "withAdapter": learned,
        "withoutAdapter": {"logprobs": [-1.0, -2.0], "text": "?"},
    }
    return trained, {"withAdapter": copy.deepcopy(learned)}


@pytest.mark.parametrize(
    ("change", "failed"),
    [
        ({"trainedRecords": 0}, {"레코드가 빠지지 않음"}),
        ({"losses": [1.0] * 40}, {"마지막 에폭의 손실이 첫 에폭의 절반 이하"}),
        ({"losses": [1.0] * 39 + [math.nan]}, {"NaN 없이 끝까지 돎", "마지막 에폭의 손실이 첫 에폭의 절반 이하"}),
        ({"gradNorms": [1.0] * 39}, {"NaN 없이 끝까지 돎", "마지막 에폭의 손실이 첫 에폭의 절반 이하"}),
        ({"memory": {"vramReservedPeakGB": 5.1}}, {"VRAM 안에 들어감"}),
        ({"withoutAdapter": {"logprobs": [-0.1, -0.2], "text": "{}"}}, {"어댑터가 답을 바꿈"}),
        ({"withAdapter": {"logprobs": [-0.1, -0.3], "text": "{}"}}, {"다시 불러도 같은 답"}),
        ({"withAdapter": {"logprobs": [-0.1, -0.2], "text": "{ }"}}, {"다시 불러도 같은 답"}),
    ],
)
def test_judge(change: dict[str, Any], failed: set[str]) -> None:
    trained, reloaded = passing()
    assert all(lora.judge(trained, reloaded).values())
    checks = lora.judge({**trained, **change}, reloaded)
    assert {name for name, passed in checks.items() if not passed} == failed


@pytest.mark.parametrize(
    ("change", "failed"),
    [
        ({}, set()),
        ({"validationLosses": [0.5, 0.5, 0.6, 0.7]}, {"검증 손실이 학습하기 전보다 낮음"}),
        ({"validationLosses": [0.5, 0.1]}, {"NaN 없이 끝까지 돎", "검증 손실이 학습하기 전보다 낮음"}),
        ({"validationLosses": [0.5, 0.1, math.nan, 0.2]}, {"NaN 없이 끝까지 돎", "검증 손실이 학습하기 전보다 낮음"}),
        ({"losses": [1.0] * 6}, {"NaN 없이 끝까지 돎", "검증 손실이 학습하기 전보다 낮음"}),
    ],
)
def test_judge_full_run(change: dict[str, Any], failed: set[str]) -> None:
    """20건을 8건씩 모으면 한 에폭이 세 걸음이다."""
    trained, reloaded = passing()
    trained |= {
        "settings": {"epochs": 3, "accumulation": 8},
        "data": {"used": 20},
        "trainedRecords": 20,
        "losses": [1.0] * 9,
        "gradNorms": [1.0] * 9,
        "validationLosses": [0.5, 0.2, 0.1, 0.3],
    }
    checks = lora.judge({**trained, **change}, reloaded)
    assert {name for name, passed in checks.items() if not passed} == failed


def test_judge_does_not_pass_nan_after_reloading() -> None:
    trained, reloaded = passing()
    reloaded["withAdapter"]["logprobs"][1] = math.nan
    assert not lora.judge(trained, reloaded)["다시 불러도 같은 답"]


def test_failure_leaves_a_record(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_: Any) -> None:
        raise RuntimeError("CUDA error")

    monkeypatch.setattr(lora, "learn", broken)
    with pytest.raises(RuntimeError):
        lora.train(lora.PRESETS["desktop-0.6b"], tmp_path, tmp_path)
    assert json.loads((tmp_path / "train.json").read_text(encoding="utf-8"))["error"] == "RuntimeError: CUDA error"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows에서는 psutil을 쓰고, 에이전트 환경에는 psutil이 없다")
def test_host_memory_outside_windows() -> None:
    assert 0.001 < lora.host_memory()["ramPeakGB"] < 100


def test_lock_has_what_pytorch_needs_on_linux() -> None:
    """이미 있는 잠금 파일에 Linux를 더하면 빠진다(pyproject.toml의 설명)."""
    lock = tomllib.loads((Path(lora.__file__).parent / "uv.lock").read_text(encoding="utf-8"))
    torch = next(package for package in lock["package"] if package["name"] == "torch")
    needed = {dependency["name"] for dependency in torch["dependencies"]}
    assert {"triton", "cuda-toolkit", "nvidia-cudnn-cu13"} <= needed
    assert any("manylinux" in wheel["url"] for wheel in torch["wheels"])


def test_models_are_pinned() -> None:
    for preset in lora.PRESETS.values():
        assert re.fullmatch(r"[0-9a-f]{40}", preset.revision)
        assert any(name.endswith(".safetensors") for name in lora.SHA256[preset.model])


def test_read_records(tmp_path: Any, exported: list[dict[str, Any]]) -> None:
    """줄바꿈처럼 보이는 글자(U+2028 등)가 든 레코드도 한 줄로 읽는다."""
    record = copy.deepcopy(exported[0])
    record["prompt"][1]["content"] += "\u2028\x85"
    path = tmp_path / "records.jsonl"
    path.write_text(json.dumps(record, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    assert lora.read_records(path) == [record]
