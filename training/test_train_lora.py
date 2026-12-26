import copy
import json
import math
import re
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


@pytest.fixture(scope="module")
def exported() -> list[dict[str, Any]]:
    documents = build_records.read_documents()
    records = read_jsonl(build_records.OUT / "records.jsonl")
    return [build_records.conversation(record, documents) for record in records]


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


def passing() -> tuple[dict[str, Any], dict[str, Any]]:
    steps = lora.RECORDS * lora.EPOCHS
    learned = {"logprobs": [-0.1, -0.2], "text": "{}"}
    trained = {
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
