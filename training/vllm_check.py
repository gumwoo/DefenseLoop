"""학습한 어댑터를 vLLM의 --lora-modules로 올려 한 번 묻는다. GPU 서버에서 training/gpu-round.sh가 부른다.

  python training/vllm_check.py image            # 쓰는 이미지의 이름
  python training/vllm_check.py run <data> <out> # out은 train_lora.py가 결과를 쓴 폴더

이미지, 정밀도, 문맥 길이는 배포에 쓰는 것(deploy/overlays/aws/vllm.yaml)과 같다.
배포의 보안 설정(사용자, 읽기 전용 루트)은 옮기지 않았다.
"""

import argparse
import json
import math
import re
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any

from train_lora import ANSWER_TOKENS

Record = dict[str, Any]

MANIFEST = Path(__file__).resolve().parents[1] / "deploy" / "overlays" / "aws" / "vllm.yaml"
CACHE = Path.home() / ".cache" / "huggingface" / "hub"
URL = "http://127.0.0.1:8000"
CONTAINER = "vllm-check"
ADAPTER = "a5"
START_LIMIT = 15 * 60  # 배포의 startupProbe와 같다
# 정답의 모든 토큰이 이 확률을 넘으면 확실히 외운 것으로 본다. 그러면 둘째 후보와 로짓이 0.8 넘게 벌어진다.
# bf16 로짓은 16과 32 사이에서 0.125씩 끊어지므로, 계산 순서가 달라도 답이 바뀌기 어렵다.
MEMORIZED = math.log(0.7)


def image() -> str:
    found = re.search(r"image: (vllm/vllm-openai:\S+@sha256:[0-9a-f]{64})", MANIFEST.read_text(encoding="utf-8"))
    if not found:
        raise SystemExit(f"{MANIFEST}에서 vLLM 이미지를 찾지 못했다.")
    return found[1]


def command(preset: Record, adapter: Path) -> list[str]:
    """캐시를 통째로 붙인다. 모델 폴더의 파일은 캐시 맨 위의 blobs까지 이어지는 링크다(huggingface_hub 2.8, Linux)."""
    model = f"models--{preset['model'].replace('/', '--')}"
    return [
        *("docker", "run", "--detach", "--name", CONTAINER, "--gpus", "all", "--shm-size", "2g"),
        *("--publish", "127.0.0.1:8000:8000", "--env", "HF_HUB_OFFLINE=1", "--env", "VLLM_NO_USAGE_STATS=1"),
        *("--volume", f"{CACHE}:/hub:ro", "--volume", f"{adapter}:/adapter:ro"),
        image(),
        f"/hub/{model}/snapshots/{preset['revision']}",
        f"--served-model-name={preset['model']}",
        "--port=8000",
        "--dtype=bfloat16",
        "--max-model-len=8192",
        "--disable-fastapi-docs",
        "--enable-lora",
        "--lora-modules",
        f"{ADAPTER}=/adapter",
    ]


def call(path: str, body: Record | None = None) -> Any:
    request = urllib.request.Request(
        URL + path,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=300) as response:
        return json.loads(response.read() or "null")


def wait() -> None:
    """뜰 때까지 기다린다. 컨테이너가 먼저 죽으면 바로 멈춘다."""
    deadline = time.monotonic() + START_LIMIT
    while time.monotonic() < deadline:
        state = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Running}}", CONTAINER], capture_output=True, text=True
        )
        if state.stdout.strip() != "true":
            raise SystemExit("vLLM이 뜨다가 꺼졌다. vllm.log를 본다.")
        try:
            call("/health")
            return
        except OSError:
            time.sleep(5)
    raise SystemExit(f"vLLM이 {START_LIMIT}초 안에 뜨지 않았다. vllm.log를 본다.")


def ask(model: str, prompt: list[Record]) -> Record:
    answer = call(
        "/v1/chat/completions",
        {"model": model, "messages": prompt, "temperature": 0, "max_tokens": ANSWER_TOKENS},
    )
    choice = answer["choices"][0]
    return {"text": choice["message"]["content"], "finish": choice["finish_reason"], "usage": answer["usage"]}


def same_answer(result: Record, trained: Record) -> bool:
    """학습 도구로 물었을 때와 글자까지 같은 답인지."""
    before: str = trained["withAdapter"]["text"]
    return bool(result["answers"][ADAPTER]["text"] == before.removesuffix("<|im_end|>").rstrip())


def judge(result: Record, trained: Record, expected: Record) -> dict[str, bool]:
    tuned, base = result["answers"][ADAPTER], result["answers"][trained["preset"]["model"]]
    try:
        said = json.loads(tuned["text"])
    except ValueError:
        said = None
    checks = {
        "기본 모델과 어댑터가 함께 올라감": {ADAPTER, trained["preset"]["model"]} <= set(result["models"]),
        "어댑터가 끝까지 답함": tuned["finish"] == "stop",
        "답이 학습한 모양의 JSON": isinstance(said, dict) and said.keys() == expected.keys(),
        "기본 모델과 답이 다름": tuned["text"] != base["text"],
    }
    # 외우지 못한 레코드에서는 계산 순서의 작은 차이로도 낱말 하나가 바뀔 수 있다.
    if min(trained["withAdapter"]["logprobs"]) > MEMORIZED:
        checks["학습 도구로 물었을 때와 같은 답"] = same_answer(result, trained)
    return checks


def run(data: Path, out: Path) -> None:
    trained = json.loads((out / "train.json").read_text(encoding="utf-8"))
    with data.open(encoding="utf-8") as lines:
        record = [json.loads(line) for line in lines][trained["data"]["probe"]]
    result: Record = {"image": image()}
    subprocess.run(["docker", "rm", "--force", CONTAINER], capture_output=True)
    started = time.monotonic()
    try:
        subprocess.run(command(trained["preset"], (out / "adapter").resolve()), check=True)
        wait()
        result["startSeconds"] = time.monotonic() - started
        result["models"] = [model["id"] for model in call("/v1/models")["data"]]
        result["answers"] = {name: ask(name, record["prompt"]) for name in (trained["preset"]["model"], ADAPTER)}
    finally:
        with (out / "vllm.log").open("wb") as log:
            subprocess.run(["docker", "logs", CONTAINER], stdout=log, stderr=subprocess.STDOUT)
        subprocess.run(["docker", "rm", "--force", CONTAINER], capture_output=True)
    result["sameAnswer"] = same_answer(result, trained)
    result["checks"] = judge(result, trained, json.loads(record["completion"][0]["content"]))
    (out / "vllm.json").write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print("학습 도구로 물었을 때와 같은 답인가:", "예" if result["sameAnswer"] else "아니오")
    for name, passed in result["checks"].items():
        print("통과" if passed else "실패", name)
    if not all(result["checks"].values()):
        raise SystemExit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description="학습한 어댑터를 vLLM에 올려 한 번 묻는다")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("image", help="쓰는 이미지의 이름을 적는다")
    running = commands.add_parser("run", help="올려서 묻는다")
    running.add_argument("data", type=Path, help="학습에 쓴 파일")
    running.add_argument("out", type=Path, help="train_lora.py가 결과를 쓴 폴더")
    args = parser.parse_args()
    if args.command == "image":
        print(image())
    else:
        run(args.data, args.out)


if __name__ == "__main__":
    main()
