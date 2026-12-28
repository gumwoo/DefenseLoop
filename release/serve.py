"""배포할 Pod처럼 vLLM을 루프백에 띄우고 앞에 Model Gateway를 둔다. GPU 서버에서 release/gpu-compare.sh가 부른다.

저장소 루트에서 실행. <판>=<폴더>는 학습 레코드의 판과 그 판으로 학습한 어댑터의 폴더다(예: s1-v2=/opt/runs/x/adapter).
  uv run --project services/agent python release/serve.py names <판>=<폴더>...      # 어댑터의 이름만 적는다
  uv run --project services/agent python release/serve.py up <회차> <판>=<폴더>...  # MODEL_API_KEY에 정한 키로 띄운다
  uv run --project services/agent python release/serve.py exposure <회차>           # 노출 경로 점검
  uv run --project services/agent python release/serve.py down

이미지, vLLM의 인자와 환경 변수는 deploy/overlays/aws/vllm.yaml에서 읽고 LoRA 설정을 더한다. 메모리 상한은 걸지 않는다.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "training"))

from train_lora import PRESETS  # noqa: E402
from vllm_check import CACHE  # noqa: E402

OVERLAY = ROOT / "deploy/overlays/aws"
CHECK = ROOT / "scripts/model-gateway-check.py"
FAKE = ROOT / "release/fake_vllm.py"
# 연습에서만 쓴다. 가짜 서버는 어느 버전에서나 돈다
FAKE_IMAGE = os.environ.get("FAKE_VLLM_IMAGE", "python:3.14.11-slim-trixie")
GATEWAY, VLLM = "release-gateway", "release-vllm"
INFERENCE, METRICS = "127.0.0.1:8080", "127.0.0.1:8081"
START_LIMIT = 15 * 60  # 배포의 startupProbe와 같다
LOCKED = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]


def sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def adapter(given: str) -> dict[str, str]:
    """이름을 가중치에서 만든다. 손으로 적으면 이름과 파일이 어긋나도 알 수 없다."""
    version, _, folder = given.partition("=")
    if not re.fullmatch(r"s1-v\d+", version):
        raise SystemExit(f"<판>=<폴더>가 아니다: {given}")
    digest = sha256(Path(folder) / "adapter_model.safetensors")
    return {"name": f"a5-{version}-{digest[:12]}", "version": version, "sha256": digest, "folder": folder}


def manifest() -> dict[str, Any]:
    text = (OVERLAY / "vllm.yaml").read_text(encoding="utf-8")
    images = re.findall(r"^ +image: (\S+@sha256:[0-9a-f]{64})$", text, re.MULTILINE)
    args = re.search(r"^ +args:\n((?: +(?:-|#) .*\n)+)", text, re.MULTILINE)
    env = re.search(r"^ +env:\n((?: +(?:- name:|value:|#) .*\n)+)", text, re.MULTILINE)
    if len(images) != 2 or not args or not env:
        raise SystemExit("vllm.yaml의 모양이 바뀌었다. 이미지, 인자, 환경 변수를 읽지 못했다.")
    flags = re.findall(r"^ +- (--\S+)$", args[1], re.MULTILINE)
    pairs = re.findall(r"- name: (\S+)\n +value: \"?([^\"\n]+)\"?\n", env[1])
    return {"vllm": images[0], "gateway": images[1], "flags": flags, "env": dict(pairs)}


def lora_flags(adapters: Sequence[dict[str, str]]) -> list[str]:
    """시작할 때만 어댑터를 올린다. 실행 중에 바꾸는 기능은 켜지 않는다(기획서 9절)."""
    if not adapters:
        return []
    modules = [f"{a['name']}=/adapters/{a['name']}" for a in adapters]
    return ["--enable-lora", f"--max-loras={len(adapters)}", "--lora-modules", *modules]


def vllm_command(found: dict[str, Any], adapters: Sequence[dict[str, str]]) -> list[str]:
    preset = PRESETS["cloud-4b"]
    writable = ["--tmpfs", "/home/vllm:exec,uid=2000,gid=0", "--tmpfs", "/tmp:exec,mode=1777"]
    volumes = [f"{CACHE}:/hub:ro", *(f"{Path(a['folder']).resolve()}:/adapters/{a['name']}:ro" for a in adapters)]
    return [
        *("docker", "run", "--detach", "--name", VLLM, "--network", f"container:{GATEWAY}", "--gpus", "all"),
        *("--user", "2000:0", *LOCKED, *writable, "--shm-size", "2g"),
        *(part for name, value in found["env"].items() for part in ("--env", f"{name}={value}")),
        *(part for volume in volumes for part in ("--volume", volume)),
        found["vllm"],
        f"/hub/models--{preset.model.replace('/', '--')}/snapshots/{preset.revision}",
        *found["flags"],
        *lora_flags(adapters),
    ]


def fake_command(found: dict[str, Any], adapters: Sequence[dict[str, str]]) -> list[str]:
    names = [base_name(found), *(a["name"] for a in adapters)]
    return [
        *("docker", "run", "--detach", "--name", VLLM, "--network", f"container:{GATEWAY}"),
        *("--user", "2000:0", *LOCKED, "--volume", f"{FAKE}:/fake_vllm.py:ro"),
        *(FAKE_IMAGE, "python", "/fake_vllm.py", *names),
    ]


def base_name(found: dict[str, Any]) -> str:
    prefix = "--served-model-name="
    return next(str(flag).removeprefix(prefix) for flag in found["flags"] if flag.startswith(prefix))


def gateway_command(found: dict[str, Any], secrets: Path) -> list[str]:
    published = [part for a in (INFERENCE, METRICS) for part in ("--publish", f"{a}:{a.rpartition(':')[2]}")]
    config = f"{OVERLAY / 'model-gateway.conf'}:/etc/model-gateway/nginx.conf:ro"
    return [
        *("docker", "run", "--detach", "--name", GATEWAY, *published, "--user", "101:101", *LOCKED),
        *("--tmpfs", "/tmp:mode=1777", "--volume", config, "--volume", f"{secrets}:/etc/nginx/secrets:ro"),
        *(found["gateway"], "nginx", "-c", "/etc/model-gateway/nginx.conf", "-g", "daemon off;"),
    ]


def key() -> str:
    given = os.environ.get("MODEL_API_KEY", "")
    if not re.fullmatch(r"(?=.*[a-z])(?=.*[A-Z])[0-9A-Za-z]{24,}", given):
        raise SystemExit("MODEL_API_KEY에 영문 대소문자와 숫자로 된 24자 이상의 키를 넣는다.")
    return given


def docker(*args: str) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if done.returncode:
        raise SystemExit(f"docker {args[0]} 실패: {done.stderr.strip()}")
    return done.stdout


def up(folder: Path, given: Sequence[str], fake: bool) -> None:
    clients, found = f'"~^Bearer {key()}$" agent;\n', manifest()
    adapters = sorted((adapter(one) for one in given), key=lambda one: one["name"])  # 적은 순서가 달라도 같은 서버다
    down()
    for one in adapters:
        readable(Path(one["folder"]))
    outer = Path(tempfile.mkdtemp(prefix="release-gateway-"))
    started = time.monotonic()
    try:
        # nginx는 다른 사용자로 돈다. 안의 폴더만 붙이고, 이 서버의 다른 사용자는 바깥 폴더의 권한(0700)이 막는다.
        secrets = outer / "secrets"
        secrets.mkdir()
        (secrets / "clients.map").write_text(clients, encoding="utf-8", newline="\n")
        readable(secrets)
        subprocess.run(gateway_command(found, secrets), check=True)
        subprocess.run((fake_command if fake else vllm_command)(found, adapters), check=True)
        wait()
    finally:
        shutil.rmtree(outer, ignore_errors=True)  # nginx는 키 파일을 시작할 때만 읽는다
    server = {
        "startedAt": datetime.now().astimezone().isoformat(timespec="seconds"),
        "startSeconds": round(time.monotonic() - started),
        "fake": fake,
        "gpu": None if fake else gpu("name,memory.total"),
        "driver": None if fake else gpu("driver_version"),
        "vllmImage": found["vllm"],
        "gatewayImage": found["gateway"],
        "gatewayConfigSha256": sha256(OVERLAY / "model-gateway.conf"),
        "flags": [*found["flags"], *lora_flags(adapters)],
        "revision": PRESETS["cloud-4b"].revision,
        "base": base_name(found),
        "adapters": [{name: a[name] for name in ("name", "version", "sha256")} for a in adapters],
    }
    save(folder / "server.json", server)
    print("떴다:", server["base"], *(a["name"] for a in adapters))


def readable(folder: Path) -> None:
    """컨테이너의 사용자가 읽게 한다. safetensors는 가중치를 쓴 사람만 읽는 파일(0600)로 저장한다."""
    folder.chmod(folder.stat().st_mode | 0o555)
    for path in folder.iterdir():
        path.chmod(path.stat().st_mode | (0o555 if path.is_dir() else 0o444))


def wait() -> None:
    """메트릭 포트가 답하면 vLLM이 다 뜬 것이다. 컨테이너가 먼저 꺼지면 바로 멈춘다."""
    deadline = time.monotonic() + START_LIMIT
    while time.monotonic() < deadline:
        for name in (GATEWAY, VLLM):
            if docker("inspect", "--format", "{{.State.Running}}", name).strip() != "true":
                raise SystemExit(f"{name}이 뜨다가 꺼졌다. docker logs {name}을 본다.")
        try:
            urllib.request.urlopen(f"http://{METRICS}/metrics", timeout=5).close()
            return
        except OSError:
            time.sleep(1)
    raise SystemExit(f"{START_LIMIT}초 안에 뜨지 않았다. docker logs {VLLM}을 본다.")


def gpu(fields: str) -> str:
    asked = ["nvidia-smi", f"--query-gpu={fields}", "--format=csv,noheader"]
    return subprocess.run(asked, capture_output=True, text=True, check=True).stdout.strip()


def exposure(folder: Path) -> None:
    server = json.loads((folder / "server.json").read_text(encoding="utf-8"))
    done = subprocess.run(
        [sys.executable, str(CHECK), "--inference", INFERENCE, "--metrics", METRICS],
        input=docker("exec", GATEWAY, "cat", "/proc/net/tcp", "/proc/net/tcp6"),
        env={**os.environ, "MODEL_GATEWAY_KEY": key(), "PYTHONIOENCODING": "utf-8"},
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    print(done.stdout + done.stderr, end="")
    kept = {name: server[name] for name in ("fake", "vllmImage", "gatewayImage", "gatewayConfigSha256")}
    checked = {"checkedAt": datetime.now().astimezone().isoformat(timespec="seconds"), "exitCode": done.returncode}
    save(folder / "exposure.json", checked | kept | {"output": (done.stdout + done.stderr).splitlines()})
    if done.returncode:
        raise SystemExit(done.returncode)


def down() -> None:
    subprocess.run(["docker", "rm", "--force", VLLM, GATEWAY], capture_output=True)


def save(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="vLLM과 Model Gateway를 배포할 Pod처럼 띄운다")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("names", help="어댑터의 이름만 적는다").add_argument("adapters", nargs="+")
    starting = commands.add_parser("up", help="띄운다. 전에 띄운 것은 지운다")
    starting.add_argument("folder", type=Path)
    starting.add_argument("adapters", nargs="*")
    starting.add_argument("--fake", action="store_true", help="vLLM 대신 가짜 서버를 띄운다(연습)")
    commands.add_parser("exposure", help="노출 경로를 점검한다").add_argument("folder", type=Path)
    commands.add_parser("down", help="지운다")
    args = parser.parse_args()
    if args.command == "names":
        for given in args.adapters:
            print(adapter(given)["name"])
    elif args.command == "up":
        up(args.folder, args.adapters, args.fake)
    elif args.command == "exposure":
        exposure(args.folder)
    else:
        down()


if __name__ == "__main__":
    main()
