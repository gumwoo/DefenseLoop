import json
import sys
from collections import defaultdict
from contextlib import nullcontext
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import record_mlflow
import train_lora

RESULT = Path(__file__).resolve().parents[1] / "experiments" / "run-qlora-local" / "results" / "desktop-0.6b.json"


@pytest.fixture
def trained() -> dict[str, Any]:
    """데스크톱에서 돌린 진짜 기록에, 그 뒤에 더한 칸을 채운 것. 40걸음을 두 에폭으로 본다."""
    result: dict[str, Any] = json.loads(RESULT.read_text(encoding="utf-8"))["train"]
    result["commit"] = "c" * 40
    result["settings"]["epochs"] = 2
    result["data"] |= {"used": 40, "version": "s1-v9", "validation": [{"group": "g", "records": 5}]}
    return result | {"validationLosses": [0.5, 0.2, 0.1]}


def test_records_settings_steps_and_versions(
    trained: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """MLflow는 테스트 환경에 없어 부르는 값만 본다. 실제로 적히는지는 이 테스트로 알 수 없다."""
    folder = tmp_path / "full-1"
    folder.mkdir()
    train_lora.write(folder / "train.json", trained)
    train_lora.write(folder / "vllm.json", {"checks": {"올라감": True, "답함": False}})
    mlflow = MagicMock()
    mlflow.start_run.return_value = nullcontext()
    mlflow.get_experiment_by_name.return_value = None
    monkeypatch.setitem(sys.modules, "mlflow", mlflow)

    record_mlflow.main(folder, tmp_path / "store")

    assert mlflow.set_tracking_uri.call_args.args[0].endswith("/store/mlflow.db")
    assert mlflow.start_run.call_args.kwargs == {"run_name": "full-1"}
    logged = mlflow.log_params.call_args.args[0]
    assert (logged["dataVersion"], logged["validationRecords"], logged["commit"]) == ("s1-v9", 5, "c" * 40)
    steps: defaultdict[str, list[int]] = defaultdict(list)
    for call in mlflow.log_metric.call_args_list:
        steps[call.args[0]].append(call.kwargs["step"])
    assert steps["loss"] == steps["grad_norm"] == steps["step_seconds"] == list(range(1, 41))
    assert steps["validation_loss"] == [0, 20, 40]
    assert mlflow.set_tags.call_args.args[0] == {"failedChecks": "result.json 없음, 답함"}


def test_a_run_that_stopped_early_does_not_look_passed(tmp_path: Path) -> None:
    assert not any(record_mlflow.checks(tmp_path).values())
    for name in ("result.json", "vllm.json"):
        train_lora.write(tmp_path / name, {"checks": {name: True}})
    assert record_mlflow.checks(tmp_path) == {"result.json": True, "vllm.json": True}


def test_a_run_whose_training_crashed_is_not_recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "mlflow", MagicMock())
    train_lora.write(tmp_path / "train.json", {"error": "OutOfMemoryError: 모자람"})
    with pytest.raises(SystemExit, match="OutOfMemoryError"):
        record_mlflow.main(tmp_path, tmp_path / "store")
