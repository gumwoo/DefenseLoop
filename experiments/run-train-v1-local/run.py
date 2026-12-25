"""학습용 요청을 이 PC에 따로 띄운 Juice Shop과 Coraza에 보내고 원자료를 남긴다.

  eval-train  평가용 세트 v1의 학습 분할. 전에 보낸 기록(run-eval-v1-local)과 결과가 같은지 본다
  train-v1    학습용 세트 v1

모든 규칙이 기록만 하는 관측과 내용 규칙이 막는 차단으로 한 번씩 보낸다. 보내는 방법과 Coraza 설정은
run-eval-v1-local의 것을 그대로 쓴다. 다른 분할은 보내지 않고 그 기록도 읽지 않는다.

떠 있는 kind에는 보내지 않는다. 이름과 포트가 다른 컨테이너 둘을 띄우고 끝나면 지운다. 이미지는 내려받지 않는다.
커밋한 results/와 섞이지 않게 비어 있는 폴더를 준다.
저장소 루트에서 실행: uv run --project services/agent python experiments/run-train-v1-local/run.py <결과 폴더>
"""

import hashlib
import importlib.util
import json
import platform
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
REQUESTS = ROOT / "waf" / "requests"
BEFORE = ROOT / "experiments" / "run-eval-v1-local" / "results"
APP, APP_PORT, APP_MEMORY = "dl-run-train-v1-app", 13010, "512m"  # 메모리 한도는 deploy/base/juice-shop.yaml과 같다.
CORAZA, CORAZA_PORT = "dl-run-train-v1-coraza", 18093
SETS = ("eval-train", "train-v1")
MODES = ("observe", "block")

type Row = dict[str, Any]


def load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


sender = load("run_eval_v1", ROOT / "experiments" / "run-eval-v1-local" / "run.py")
eval_v1 = sender.eval_v1
load("train_v1_values", REQUESTS / "train_v1_values.py")  # train_v1이 import한다.
train_v1 = load("train_v1", REQUESTS / "train_v1.py")
docker = sender.docker


def items(name: str) -> list[Any]:
    """시험 ID 순서로 보낸다. 이름이 SETS에 없으면 멈춘다."""
    chosen = {
        "eval-train": lambda: [item for item in eval_v1.build_items() if item.split == "train"],
        "train-v1": train_v1.build_items,
    }[name]()
    return sorted(chosen, key=eval_v1.test_id)


def app_image() -> str:
    image: str = sender.policy_probe.probe.image("deploy/base/juice-shop.yaml")
    return image


def environment(note: str) -> Row:
    files = ("eval-v1/train/attack.yaml", "eval-v1/train/benign.yaml", "train-v1/requests.jsonl")
    return {
        "kind": "local-docker",
        "note": note,
        "date": datetime.now(UTC).date().isoformat(),
        "os": platform.platform(),
        "app": app_image(),
        "appVersion": sender.get_json("/rest/admin/application-version")["version"],
        "requestSetSha256": {
            file: hashlib.sha256((REQUESTS / file).read_text(encoding="utf-8").encode()).hexdigest() for file in files
        },
    }


def start_app() -> None:
    docker(
        "run", "-d", "--pull", "never", "--name", APP, "--user", "65532:65532", "--memory", APP_MEMORY,
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-p", f"127.0.0.1:{APP_PORT}:3000", app_image(),
    )  # fmt: skip
    for _ in range(120):
        answer = sender.send_once(
            APP_PORT, "GET", "/rest/admin/application-version", sender.generate.BASE_HEADERS, None
        )
        if answer["status"] == 200:
            return
        time.sleep(1)
    sys.exit("2분을 기다려도 앱이 답하지 않는다.")


def judgements(path: Path) -> dict[str, tuple[bool, list[str], str | None]]:
    """시험 ID → 막혔는지, 걸린 규칙, 막은 규칙."""
    found = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        headers = json.loads(line)["transaction"]["request"]["headers"]
        interrupted, rules, stopped_by = sender.judged(line)
        found[headers[sender.generate.TEST_ID_HEADER.lower()][0]] = (interrupted, sorted(rules), stopped_by)
    return found


def compare(out: Path) -> bool:
    """전에 보낸 학습 분할의 기록과 같은지."""
    result = {}
    for mode in MODES:
        before = judgements(BEFORE / mode / "train" / "audit.jsonl")
        after = judgements(out / mode / "eval-train" / "audit.jsonl")
        differs = [
            {"testId": test_id, "before": before.get(test_id), "after": after.get(test_id)}
            for test_id in sorted(before.keys() | after.keys())
            if before.get(test_id) != after.get(test_id)
        ]
        result[mode] = {"before": len(before), "after": len(after), "differs": differs}
        print(f"{mode}: 전 기록 {len(before)}건, 이번 {len(after)}건, 막힘이나 걸린 규칙이 다른 것 {len(differs)}건")
    sender.write_json(out / "compare.json", result)
    return not any(row["differs"] for row in result.values())


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = Path(sys.argv[1])
    if out.exists() and any(out.iterdir()):
        sys.exit(f"결과 폴더가 비어 있지 않다. 옛 결과와 섞이지 않게 새 폴더를 준다: {out}")
    for image in (app_image(), sender.policy_probe.probe.image("deploy/overlays/local/coraza.yaml")):
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True, check=False).returncode:
            sys.exit(f"이 PC에 이미지가 없거나 Docker가 꺼져 있다: {image}")
    if left := {APP, CORAZA} & set(docker("ps", "-a", "--format", "{{.Names}}").split()):
        sys.exit(f"같은 이름의 컨테이너가 있다. 다른 실행이 돌고 있는지 본다: {sorted(left)}")
    # 보내는 함수들은 자기 모듈의 이 이름들을 읽는다. 바꿔 두면 kind로 이은 포트(13000)를 쓰지 않는다.
    vars(sender).update(APP_PORT=APP_PORT, CORAZA=CORAZA, CORAZA_PORT=CORAZA_PORT, items=items, environment=environment)
    try:
        start_app()
        sender.run_waf(out, list(SETS))
    finally:
        docker("rm", "-f", APP, CORAZA, check=False)  # Coraza가 뜨다 실패하면 run_waf가 지우지 않는다.
    checks = [json.loads(path.read_text(encoding="utf-8"))["wrong"] for path in out.glob("*/*/check.json")]
    same = compare(out)
    if any(checks) or not same:
        sys.exit("어긋난 요청이 있거나 전 기록과 다르다. 까닭은 check.json과 compare.json에 있다.")


if __name__ == "__main__":
    main()
