# /// script
# requires-python = "==3.13.*"
# dependencies = ["mlflow==3.19.0"]
#
# [tool.uv]
# exclude-newer = "2026-12-26T00:00:00Z"
# ///
"""GPU 서버에서 받은 결과 폴더를 이 PC의 MLflow에 적는다. 서버를 띄우지 않고 SQLite 파일에 바로 쓴다.

  just training-record <결과 폴더> <MLflow 폴더>

GPU 서버는 회차마다 지우므로 거기서는 JSON만 남긴다. 학습 환경에 MLflow를 넣으면 pyarrow 등의 판이 내려가 따로 둔다.
"""

# mypy: disable-error-code="import-not-found,import-untyped"

import json
import sys
from pathlib import Path
from typing import Any

Record = dict[str, Any]

EXPERIMENT = "s1-lora"


def params(trained: Record) -> Record:
    """학습 설정, 데이터의 판, 코드의 판."""
    data = trained["data"]
    return {
        **trained["preset"],
        **trained["settings"],
        "dataVersion": data.get("version", "8건 확인"),
        "dataSha256": data["sha256"],
        "trainRecords": data["used"],
        "validationRecords": sum(group["records"] for group in data.get("validation", [])),
        "commit": trained["commit"],
        "gpu": trained["environment"]["gpu"],
        **{f"package.{name}": version for name, version in trained["environment"]["packages"].items()},
    }


def series(trained: Record) -> dict[str, list[tuple[int, float]]]:
    """걸음마다의 값. 검증 손실은 0이 학습하기 전이다."""
    per_step = {"loss": "losses", "grad_norm": "gradNorms", "step_seconds": "stepSeconds"}
    found = {name: list(enumerate(trained[key], 1)) for name, key in per_step.items()}
    validation = trained["validationLosses"]
    epoch = len(trained["losses"]) // trained["settings"]["epochs"]
    return found | {"validation_loss": [(i * epoch, value) for i, value in enumerate(validation)]}


def summary(trained: Record) -> dict[str, float]:
    return {**trained["memory"], "train_seconds": sum(trained["stepSeconds"])}


def checks(folder: Path) -> dict[str, bool]:
    """reload와 vLLM 확인의 판정. 앞에서 멈춰 파일이 없으면 그것도 실패로 적는다."""
    found: dict[str, bool] = {}
    for name in ("result.json", "vllm.json"):
        if (folder / name).exists():
            found |= json.loads((folder / name).read_text(encoding="utf-8"))["checks"]
        else:
            found[f"{name} 없음"] = False
    return found


def main(folder: Path, store: Path) -> None:
    import mlflow

    trained = json.loads((folder / "train.json").read_text(encoding="utf-8"))
    if "stepSeconds" not in trained:
        raise SystemExit(f"학습이 중간에 멈춘 회차라 적을 값이 없다. {trained.get('error', '')}")
    store = store.resolve()
    store.mkdir(parents=True, exist_ok=True)
    mlflow.set_tracking_uri(f"sqlite:///{(store / 'mlflow.db').as_posix()}")
    if mlflow.get_experiment_by_name(EXPERIMENT) is None:
        mlflow.create_experiment(EXPERIMENT, artifact_location=(store / "artifacts").as_uri())
    mlflow.set_experiment(EXPERIMENT)
    passed = checks(folder)
    with mlflow.start_run(run_name=folder.resolve().name):
        mlflow.log_params(params(trained))
        mlflow.log_metrics(summary(trained))
        for name, values in series(trained).items():
            for step, value in values:
                mlflow.log_metric(name, value, step=step)
        mlflow.set_tags({"failedChecks": ", ".join(name for name, ok in passed.items() if not ok) or "없음"})
        mlflow.log_artifacts(str(folder))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
