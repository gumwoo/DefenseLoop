"""Model Gateway 설정을 가짜 vLLM 앞에 띄우고 model-gateway-check.py가 제대로 가르는지 본다. Docker가 떠 있어야 한다.

- 저장소의 설정에서는 점검이 통과해야 한다.
- 일부러 틀린 설정에서는 실패해야 한다. 통과하면 점검이 그 실수를 못 보는 것이다.
- 가짜 vLLM은 모든 경로에 200을 주고, 받은 요청을 로그에 남긴다. 응답으로는 드러나지 않는 것(허용하지 않은 요청이나
  헤더가 vLLM에 닿음, 키가 프록시 로그에 남음)은 두 로그로 본다.
- 출처에 따라 다르게 답하는 설정은 요청으로 드러나지 않으므로 설정의 글자로 본다.

Pod처럼 프록시와 가짜 vLLM이 네트워크를 같이 쓰게 띄우고, 끝나면 여기서 띄운 컨테이너만 지운다.
사용: python scripts/model-gateway-selftest.py
"""

import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OVERLAY = ROOT / "deploy/overlays/aws"
CONFIG = (OVERLAY / "model-gateway.conf").read_text(encoding="utf-8")

FAKE_VLLM = """
worker_processes 1;
pid /tmp/nginx.pid;
events { worker_connections 1024; }
http {
  log_format seen escape=json '{"method":"$request_method","path":"$request_uri","host":"$http_host",'
    '"authorization":"$http_authorization","upgrade":"$http_upgrade",'
    '"forwarded":"$http_x_forwarded_for$http_x_forwarded_prefix$http_x_original_url$http_x_http_method_override"}';
  access_log /dev/stdout seen;
  client_body_temp_path /tmp/a;
  proxy_temp_path /tmp/b;
  fastcgi_temp_path /tmp/c;
  uwsgi_temp_path /tmp/d;
  scgi_temp_path /tmp/e;
  server {
    listen 127.0.0.1:8000;
    location / { return 200 '{"data":[{"id":"fake"}]}'; }
  }
}
"""

ALLOWED = {("POST", "/v1/chat/completions"), ("GET", "/v1/models"), ("GET", "/metrics")}
MODELS_RULE = '"~^8080 GET /v1/models$" /v1/models;'
CONTENT_TYPE = "proxy_set_header Content-Type $content_type;"
LOG_CLIENT = '"client":"$client_name",'
LOOPBACK = "listen 127.0.0.1:8000;"
CLIENTS = "map $http_authorization $client_name"
PASS = "proxy_pass http://127.0.0.1:8000;"
TO_VLLM = f"{{ {PASS} }}"
COMPLETIONS = "location = /v1/completions"

# 이름: {바꿀 글자: 바꾼 글자}. LOOPBACK은 가짜 vLLM의 설정이고 나머지는 프록시 설정이다. 점검이 실패해야 한다.
MISTAKES = {
    "허용 목록에 /invocations를 더함": {MODELS_RULE: MODELS_RULE + ' "~^8080 POST /invocations$" /invocations;'},
    "메트릭 포트에 추론 경로를 더함": {
        MODELS_RULE: MODELS_RULE + ' "~^8081 POST /v1/chat/completions$" /v1/chat/completions;'
    },
    "경로의 끝을 고정하지 않음": {MODELS_RULE: '"~^8080 GET /v1/models" $request_uri;'},
    "/v1 아래를 모두 엶": {MODELS_RULE: MODELS_RULE + ' "~^8080 [A-Z]+ /v1/" $request_uri;'},
    "대소문자를 가리지 않음": {MODELS_RULE: '"~*^8080 GET /v1/models$" /v1/models;'},
    "문자열로 비교함(map은 대소문자를 안 가린다)": {MODELS_RULE: '"8080 GET /v1/models" /v1/models;'},
    "정규화한 경로로 비교함": {"$request_method $request_uri": "$request_method $uri"},
    "메서드를 보지 않음": {MODELS_RULE: '"~^8080 [A-Z]+ /v1/models$" /v1/models;'},
    # 실제 vLLM은 점검이 보내는 빈 본문에 4xx를 준다. 200이 아니라고 막힌 것으로 세면 안 된다.
    "허용 목록을 거치지 않는 location을 더하고 vLLM은 400을 줌": {
        "listen 8080;": f"listen 8080; {COMPLETIONS} {TO_VLLM}",
        LOOPBACK: f"{LOOPBACK} {COMPLETIONS} {{ return 400; }}",
    },
    "허용 목록을 거치지 않는 location이 출처를 봄(여기서는 403)": {
        "listen 8080;": f"listen 8080; location = /invocations {{ allow 10.0.0.0/8; deny all; {PASS} }}"
    },
    "허용 목록을 거치지 않는 location이 다른 키를 봄(여기서는 401)": {
        "listen 8080;": "listen 8080; location = /tokenize { "
        f'if ($http_x_admin_key != "ops") {{ return 401; }} {PASS} }}'
    },
    "이름이 있는 server를 같은 포트에 더함": {
        "  # 메트릭 포트.": f"  server {{ listen 8080; server_name model-gateway.serving; location / {TO_VLLM} }}\n"
        "  # 메트릭 포트."
    },
    "키를 확인하지 않음": {'if ($client_name = "")': 'if ($client_name = "x")'},
    "메트릭 포트가 큰 본문을 받음": {"client_max_body_size 1k;": ""},
    "다른 포트로도 vLLM을 엶": {
        "server_tokens off;": f"server_tokens off; server {{ listen 8082; location / {TO_VLLM} }}"
    },
    "vLLM이 모든 주소에 바인딩함": {LOOPBACK: "listen 8000;"},
}
# 점검의 응답으로는 드러나지 않아 로그나 설정의 글자에서 잡아야 하는 것
HIDDEN_MISTAKES = {
    "받은 헤더를 그대로 넘김": {"proxy_pass_request_headers off;": "proxy_pass_request_headers on;"},
    "Host를 그대로 넘김": {CONTENT_TYPE: CONTENT_TYPE + " proxy_set_header Host $http_host;"},
    "X-Forwarded-For를 넘김": {
        CONTENT_TYPE: CONTENT_TYPE + " proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"
    },
    "키를 프록시 로그에 남김": {
        LOG_CLIENT: LOG_CLIENT + '"key":"$http_authorization",',
        "access_log /dev/stdout gateway;": "access_log /dev/stderr gateway;",
    },
    "location을 더하고 다른 출처에는 404를 줌": {
        "listen 8080;": f'listen 8080; location = /sleep {{ if ($remote_addr !~ "^10[.]") {{ return 404; }} {PASS} }}'
    },
    "출처에 따라 키를 안 봄": {
        f'{CLIENTS} {{\n    default "";': 'geo $trusted { default ""; 10.0.0.0/8 trusted; } '
        f"{CLIENTS} {{\n    default $trusted;"
    },
}


def docker(*args: str) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if done.returncode:
        raise RuntimeError(f"docker {args[0]} 실패: {done.stderr.strip()}")
    return done.stdout + done.stderr


def gateway_image() -> str:
    found = re.search(r"image: (nginx:\S+)", (OVERLAY / "vllm.yaml").read_text(encoding="utf-8"))
    if not found:
        raise RuntimeError("vllm.yaml에서 nginx 이미지를 찾지 못했다")
    return found[1]


def run_check(image: str, changes: dict[str, str]) -> tuple[list[str], list[str]]:
    """설정 하나를 띄워 점검하고, 점검에서 실패한 것과 로그나 설정에서 걸린 것을 돌려준다."""
    gateway, fake = CONFIG, FAKE_VLLM
    for old, new in changes.items():
        if (gateway + fake).count(old) != 1:
            raise RuntimeError(f"설정이 바뀌어 틀리게 만들 자리를 찾지 못했다: {old}")
        gateway, fake = gateway.replace(old, new), fake.replace(old, new)

    key = secrets.token_hex(16) + "aB"  # 대소문자를 바꾼 키도 시험하므로 글자를 섞는다.
    name = f"model-gateway-selftest-{secrets.token_hex(4)}"
    with tempfile.TemporaryDirectory() as directory:
        files = {
            "gateway/nginx.conf": gateway,
            "fake/nginx.conf": fake,
            "secrets/clients.map": f'"~^Bearer {key}$" agent;\n',
        }
        for path, text in files.items():
            target = Path(directory, path)
            target.parent.mkdir()
            target.write_text(text, encoding="utf-8", newline="\n")
        nginx = ["--user", "101:101", "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL"]
        command = [image, "nginx", "-c", "/etc/model-gateway/nginx.conf", "-g", "daemon off;"]
        try:
            ports = [part for port in (8080, 8081) for part in ("-p", f"127.0.0.1::{port}")]
            config = ["-v", f"{directory}/gateway:/etc/model-gateway:ro"]
            clients = ["-v", f"{directory}/secrets:/etc/nginx/secrets:ro"]
            docker("run", "-d", "--name", name, *ports, *nginx, *config, *clients, *command)
            config = ["-v", f"{directory}/fake:/etc/model-gateway:ro"]
            docker("run", "-d", "--name", f"{name}-vllm", "--network", f"container:{name}", *nginx, *config, *command)
            inference, metrics = (docker("port", name, str(p)).splitlines()[0].strip() for p in (8080, 8081))
            wait_until_ready(metrics)
            script = [sys.executable, str(ROOT / "scripts/model-gateway-check.py")]
            check = subprocess.run(
                [*script, "--inference", inference, "--metrics", metrics],
                input=docker("exec", name, "cat", "/proc/net/tcp", "/proc/net/tcp6"),
                env={**os.environ, "MODEL_GATEWAY_KEY": key, "PYTHONIOENCODING": "utf-8"},
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            if check.returncode not in (0, 1):
                raise RuntimeError(f"점검이 끝까지 돌지 못했다: {check.stderr.strip()}")
            failures = [line for line in check.stdout.splitlines() if line.startswith("FAIL")]
            if bool(failures) != bool(check.returncode):
                raise RuntimeError(f"점검의 종료 코드({check.returncode})가 출력과 맞지 않는다: {check.stderr.strip()}")
            found = leaked(docker("logs", f"{name}-vllm")) + unseen(gateway)
            if key in docker("logs", name):
                found.append("프록시 로그에 키가 남음")
            return failures, found
        finally:
            subprocess.run(["docker", "rm", "-f", f"{name}-vllm", name], capture_output=True)


def wait_until_ready(address: str) -> None:
    deadline = time.monotonic() + 30
    while True:
        try:
            urllib.request.urlopen(f"http://{address}/metrics", timeout=5).close()
            return
        except (OSError, urllib.error.URLError) as error:
            if time.monotonic() > deadline:
                raise RuntimeError(f"프록시가 뜨지 않았다: {error}") from error
            time.sleep(0.2)


def leaked(log: str) -> list[str]:
    """가짜 vLLM이 받은 요청 가운데 허용하지 않은 것이나, 넘기지 않기로 한 헤더가 붙은 것."""
    requests = {line for line in log.splitlines() if line.startswith("{")}
    if not requests:
        return ["가짜 vLLM의 로그가 비었다"]
    found = []
    for line in sorted(requests):
        seen = json.loads(line)
        request, host = (seen.pop("method"), seen.pop("path")), seen.pop("host")
        if request not in ALLOWED or host != "127.0.0.1:8000" or any(seen.values()):
            found.append(f"vLLM에 닿음  {line}")
    return found


def unseen(config: str) -> list[str]:
    """허용 목록을 거치지 않는 길이나 출처에 따라 갈리는 답이 생길 수 있는 설정. 출처는 NetworkPolicy가 가린다."""
    code = re.sub(r"#.*", "", config)
    blocks = re.findall(r"\b(server|location[^{;]*?)\s*{", code)
    found = [] if blocks == ["server", "location /"] * 2 else [f"server와 location이 늘거나 바뀜: {blocks}"]
    by_source = re.findall(r"\b(?:geo|allow|deny)\b|\$(?:binary_)?remote_addr\b", code)
    return found + ([f"출처를 보는 설정: {by_source}"] if by_source else [])


def main() -> int:
    image = gateway_image()
    docker("pull", "-q", image)
    plans: dict[str, dict[str, str]] = {"저장소의 설정": {}, **MISTAKES, **HIDDEN_MISTAKES}
    with ThreadPoolExecutor(6) as pool:
        outcomes = list(pool.map(lambda changes: run_check(image, changes), plans.values()))
    wrong = 0
    for name, (failures, found) in zip(plans, outcomes, strict=True):
        if name in MISTAKES:
            ok, shown = bool(failures), failures[:1]
        elif name in HIDDEN_MISTAKES:
            ok, shown = bool(found), found[:1]
        else:
            ok, shown = not failures and not found, failures + found
        wrong += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {name}: 점검 실패 {len(failures)}건, 로그·설정에서 걸린 것 {len(found)}건")
        for problem in shown:
            print(f"      {problem}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
