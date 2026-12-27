import copy
import json
from typing import Any

import pytest
import vllm_check as vllm

MODEL = "Qwen/Qwen3-4B-Instruct-2507"
ANSWER = {"incidentType": "WAF_MISS", "templateId": "waf-rule-block-v1"}
TEXT = json.dumps(ANSWER)


def test_command_matches_the_deployment(tmp_path: Any) -> None:
    """이미지와 추론 설정이 배포와 다르면, 여기서 올라가도 배포에서 올라간다고 말할 수 없다."""
    manifest = vllm.MANIFEST.read_text(encoding="utf-8")
    command = vllm.command({"model": MODEL, "revision": "abc"}, tmp_path)
    assert f"image: {vllm.image()}\n" in manifest
    for argument in command:
        if argument.startswith(("--served-model-name=", "--port=", "--dtype=", "--max-model-len=")):
            assert f"- {argument}\n" in manifest
    assert command[-2:] == ["--lora-modules", "a5=/adapter"]
    assert "127.0.0.1:8000:8000" in command
    # 링크가 모델 폴더 밖을 가리키므로 캐시 전체가 보여야 한다.
    assert f"{vllm.CACHE}:/hub:ro" in command
    assert "/hub/models--Qwen--Qwen3-4B-Instruct-2507/snapshots/abc" in command


def passing() -> tuple[dict[str, Any], dict[str, Any]]:
    usage = {"prompt_tokens": 1}
    result = {
        "models": [MODEL, "a5"],
        "answers": {
            MODEL: {"text": "?", "finish": "stop", "usage": usage},
            "a5": {"text": TEXT, "finish": "stop", "usage": usage},
        },
    }
    trained = {
        "preset": {"model": MODEL},
        "withAdapter": {"text": TEXT + "<|im_end|>", "logprobs": [-0.01, -0.3]},
    }
    return result, trained


@pytest.mark.parametrize(
    ("answer", "failed"),
    [
        ({}, set()),
        ({"finish": "length"}, {"어댑터가 끝까지 답함"}),
        ({"text": "모름"}, {"답이 학습한 모양의 JSON", "학습 도구로 물었을 때와 같은 답"}),
        ({"text": '{"incidentType": "WAF_MISS"}'}, {"답이 학습한 모양의 JSON", "학습 도구로 물었을 때와 같은 답"}),
        ({"text": "?"}, {"답이 학습한 모양의 JSON", "기본 모델과 답이 다름", "학습 도구로 물었을 때와 같은 답"}),
        ({"text": json.dumps(ANSWER | {"templateId": "NO_ACTION"})}, {"학습 도구로 물었을 때와 같은 답"}),
    ],
)
def test_judge(answer: dict[str, Any], failed: set[str]) -> None:
    result, trained = passing()
    result["answers"]["a5"] |= answer
    checks = vllm.judge(result, trained, ANSWER)
    assert {name for name, passed in checks.items() if not passed} == failed


def test_judge_needs_both_models() -> None:
    result, trained = passing()
    result["models"].remove("a5")
    assert not vllm.judge(result, trained, ANSWER)["기본 모델과 어댑터가 함께 올라감"]


def test_a_record_it_did_not_memorize_may_be_answered_differently() -> None:
    result, trained = copy.deepcopy(passing())
    trained["withAdapter"] = {"text": "다른 답<|im_end|>", "logprobs": [-0.01, -0.4]}
    assert all(vllm.judge(result, trained, ANSWER).values())
