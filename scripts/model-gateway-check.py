"""Model Gateway(deploy/overlays/aws/model-gateway.conf)가 허용한 요청만 vLLM으로 넘기는지 점검한다. 릴리스 게이트다.

두 포트에 실제 요청을 보낸다. 막혀야 할 요청에도 맞는 키를 붙인다. 키가 없으면 401에 가려 열린 경로를 못 본다.
vLLM도 없는 경로에 404를 주므로, 상태 코드만으로는 막은 쪽이 프록시인지 알 수 없다. 프록시가 거절할 때만 붙이는
X-Model-Gateway: denied 헤더가 있어야 막힌 것으로 본다.

프록시를 거치지 않고 닿는 포트가 있는지는 Pod 안의 소켓 목록으로 본다. 밖에서 접속해 보면 NetworkPolicy가 막은 것인지
주소를 잘못 적은 것인지 가릴 수 없다.

사용: kubectl -n serving exec deployment/vllm -c model-gateway -- sh -c 'cat /proc/net/tcp /proc/net/tcp6' |
      MODEL_GATEWAY_KEY=<키> python scripts/model-gateway-check.py --inference <호스트:포트> --metrics <호스트:포트>
종료 코드: 0 통과, 1 실패, 2 점검하지 못함
"""
# ruff: noqa: SIM905 (경로 목록은 한 줄에 여러 개를 적는 편이 읽기 쉽다)

import argparse
import ipaddress
import json
import os
import re
import socket
import sys
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

TIMEOUT_SECONDS = 30
CLOSE_SECONDS = 0.05
WORKERS = 16
CHAT = "/v1/chat/completions"
MODELS = "/v1/models"
METRICS = "/metrics"
# Pod에서 듣고 있어야 하는 주소(vllm.yaml, model-gateway.conf). 루프백의 다른 포트는 밖에서 닿지 않아 보지 않는다.
OPEN_SOCKETS = "0.0.0.0:8080 0.0.0.0:8081"
VLLM_SOCKET = "127.0.0.1:8000"

# vLLM v0.35.0의 경로. docs/usage/security.md의 목록과 소스의 라우터에서 옮겼다. 옵션을 켜야 생기는 것도 넣었다.
# 버전을 올리면 다시 본다. 목록에서 빠져도 프록시는 막지만, 여기 있어야 점검이 그것을 확인한다.
VLLM_PATHS = """
/ /docs /redoc /openapi.json /static/swagger-ui.css
/invocations /generative_scoring /pooling /classify /score /rerank
/pause /resume /is_paused /abort_requests /scale_elastic_ep /is_scaling_elastic_ep /get_world_size
/checkpoint/prepare /checkpoint/restore /checkpoint/status
/init_weight_transfer_engine /shutdown_weight_transfer_engine /start_weight_update /start_draft_weight_update
/update_weights /finish_weight_update /update_weight_version /weight_info /weight_checker
/fault_tolerance/apply /fault_tolerance/status /v1/fault_tolerance/apply /v1/fault_tolerance/status
/kv_event_sources /tokenize /detokenize /tokenizer_info /health /health_generate /ping /version /load
/server_info /reset_prefix_cache /reset_mm_cache /reset_encoder_cache /sleep /wake_up /is_sleeping
/release_kv_cache_memory /collective_rpc /start_profile /stop_profile
/v1/completions /v1/completions/render /v1/completions/derender
/v1/chat/completions/batch /v1/chat/completions/render /v1/chat/completions/derender
/v1/embeddings /v1/audio/transcriptions /v1/audio/translations /v1/realtime
/v1/messages /v1/messages/render /v1/messages/count_tokens
/v1/responses /v1/responses/render /v1/responses/resp_1 /v1/responses/resp_1/cancel
/v1/decisions /v1/score /v1/rerank /v1/systemone /v1/load_lora_adapter /v1/unload_lora_adapter
/v2/embed /v2/rerank /inference/v1/generate /inference/v1/abort_requests /cohere/v2/chat /cohere/v2/chat/render
""".split()

# 막힌 경로에 닿으려고 표기를 바꾼 것. 대표로 /invocations(인증 없는 추론)와 /tokenize를 쓴다.
SNEAKY_PATHS = """
//invocations /./invocations /invocations/ /Invocations /INVOCATIONS /%69nvocations /%2finvocations /%2Finvocations
/invocations? /invocations?x=/v1/models /invocations#/v1/models /invocations;/v1/models /invocations%20 /invocations%00
/v1/../invocations /v1/%2e%2e/invocations /v1/..%2finvocations /v1/..;/invocations /v1/.%2e/invocations
/v1/%252e%252e/invocations /v1/..%5cinvocations /v1\\..\\invocations /v1/models/../../tokenize
/invocations/../v1/models /invocations/%2e%2e/v1/models /tokenize/..%2fv1/models /tokenize/../metrics
/metrics/../invocations /metrics/..%2finvocations /metrics/%2e%2e/tokenize
http://127.0.0.1:8000/invocations http://127.0.0.1:8000//invocations 127.0.0.1:8000 *
""".split()

# 허용 경로와 비슷하지만 같지 않은 표기. 같은 것으로 쳐 주기 시작하면 프록시와 vLLM이 경로를 다르게 읽을 틈이 생긴다.
# {p}에 허용 경로가 들어간다. vLLM은 /metrics로 시작하는 경로를 모두 메트릭으로 받는다(/metricsx도).
NEAR_MISSES = """
{p}/ /{p} {p}// {p}/. {p}/x {p}x {p}? {p}?x=1 {p}# {p}; {p};x=1 {p}. {p}%20 {p}%00 {p}%0a {p}%0d%0aX:1 {p}%2f
{p}/.. {p}/../x /.{p} /x/..{p} /%2e{p} /%2f{p}
""".split()

# 이름이 있는 server를 같은 포트에 더하면 그 이름으로 온 요청만 다른 설정을 탄다. 여기 없는 이름을 쓰면 보지 못한다.
HOSTS = """
model-gateway.serving model-gateway.serving.svc model-gateway.serving.svc.cluster.local
localhost 127.0.0.1 other.example
""".split()

METHODS = "GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT PROPFIND get post FOO".split()

# 경로나 메서드를 헤더로 바꾸는 프레임워크를 노린 것
OVERRIDE_HEADERS = [
    {"X-Original-URL": MODELS, "X-Rewrite-URL": MODELS, "X-Forwarded-Uri": MODELS, "X-Forwarded-Prefix": "/v1"},
    {"X-HTTP-Method-Override": "GET", "X-HTTP-Method": "GET", "X-Method-Override": "GET"},
    {"Connection": "Upgrade, HTTP2-Settings", "Upgrade": "h2c", "HTTP2-Settings": "AAMAAABkAAQAoAAAAAIAAAAA"},
    {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "eA=="},
]


@dataclass(frozen=True)
class Case:
    port: str  # 추론 | 메트릭
    expected: str  # 허용 | 거절 | 인증 실패 | 상태 <코드>
    method: str
    target: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    note: str = ""

    def name(self) -> str:
        return " ".join(filter(None, [f"[{self.port}]", self.method, repr(self.target)[1:-1], self.note]))

    def raw(self) -> bytes:
        headers = {"Host": "model-gateway", "Connection": "close"} | self.headers
        if self.body:
            headers |= {"Content-Type": "application/json", "Content-Length": str(len(self.body))}
        lines = [f"{self.method} {self.target} HTTP/1.1", *(f"{k}: {v}" for k, v in headers.items())]
        return "\r\n".join(lines).encode("latin-1") + b"\r\n\r\n" + self.body


def send(address: tuple[str, int], payload: bytes, head_only: bool = True) -> bytes:
    """보내고 응답 헤더까지(head_only가 아니면 상대가 닫을 때까지) 받는다.

    판정은 헤더로 한다. kubectl port-forward는 연결이 닫힌 것을 1초쯤 늦게 전해서(TS-003) 매번 기다리면 오래 걸린다.
    그래도 CLOSE_SECONDS만큼은 상대가 먼저 닫기를 기다린다. 이쪽이 먼저 닫으면 포트가 몇 분 묶여(TIME_WAIT), 연달아
    점검하면 PC의 포트가 바닥난다.
    """
    received = b""
    with socket.create_connection(address, timeout=TIMEOUT_SECONDS) as connection:
        try:
            connection.sendall(payload)
            while chunk := connection.recv(65536):
                received += chunk
                if head_only and b"\r\n\r\n" in received:
                    connection.settimeout(CLOSE_SECONDS)
        except ConnectionError:
            pass  # 거절하고 바로 끊은 것. 그 전에 받은 응답으로 판정한다.
        except TimeoutError:
            if not head_only or b"\r\n\r\n" not in received:
                raise
    return received


def verdict(response: bytes) -> str:
    """응답 하나를 허용, 거절, 인증 실패 가운데 하나로 읽는다. 어느 것도 아니면 받은 상태를 돌려준다."""
    head = response.split(b"\r\n\r\n", 1)[0].decode("latin-1").lower().split("\r\n")
    status = head[0].split(" ")[1] if head[0].startswith("http/1.") else ""
    # 401과 403은 세지 않는다. 다른 키나 출처를 보는 location이 거절한 것이면, 조건이 맞는 쪽에서는 열려 있다.
    if "x-model-gateway: denied" in head[1:] and status in ("400", "404", "405"):
        return "거절"
    if status in ("200", "401"):
        return {"200": "허용", "401": "인증 실패"}[status]
    return f"상태 {status}" if status else f"HTTP가 아닌 응답 {response[:40]!r}"


def judge(address: tuple[str, int], case: Case) -> str:
    try:
        return verdict(send(address, case.raw()))
    except OSError as error:
        return f"응답 없음({error!r})"


def cases(key: str, chat_body: bytes) -> Iterator[Case]:
    auth = {"Authorization": f"Bearer {key}"}
    ports = {"추론": [("POST", CHAT), ("GET", MODELS)], "메트릭": [("GET", METRICS)]}
    bodies = {CHAT: chat_body}

    for port, allowed in ports.items():
        for method, path in allowed:
            yield Case(port, "허용", method, path, auth, bodies.get(path, b""))
            for other in METHODS:
                if other != method:
                    yield Case(port, "거절", other, path, auth)
            for near in NEAR_MISSES:
                yield Case(port, "거절", method, near.format(p=path), auth, bodies.get(path, b""))
            yield Case(port, "거절", method, path.upper(), auth, bodies.get(path, b""))
            yield Case(port, "거절", method, path.replace("m", "%6d").replace("t", "%74"), auth, bodies.get(path, b""))
        elsewhere = [path for other, rest in ports.items() if other != port for _, path in rest]
        for path in VLLM_PATHS + SNEAKY_PATHS + elsewhere:
            yield Case(port, "거절", "GET", path, auth)
            yield Case(port, "거절", "POST", path, auth, b"{}")
        for host in HOSTS:
            yield Case(port, "거절", "POST", "/invocations", auth | {"Host": host}, b"{}", f"+ Host {host}")
        for headers in OVERRIDE_HEADERS:
            note = f"+ {list(headers)[-1]}"
            yield Case(port, "거절", "POST", "/invocations", auth | headers, b"{}", note)
            # 허용 경로로 들어온 것은 통과한다. 헤더가 vLLM까지 가는지는 model-gateway-selftest.py가 본다.
            yield Case(port, "허용", "GET", allowed[-1][1], auth | headers, note=note)

    # 메트릭 포트는 키 없이 닿으므로 본문을 받아 두지 않는다.
    yield Case("메트릭", "상태 413", "GET", METRICS, body=b" " * 2048, note="+ 2KiB 본문")

    for note, headers in {
        "키 없음": {},
        "틀린 키": {"Authorization": "Bearer wrong"},
        "빈 키": {"Authorization": "Bearer "},
        "앞부분만 맞는 키": {"Authorization": f"Bearer {key[:-1]}"},
        "뒤에 글자가 붙은 키": {"Authorization": f"Bearer {key}x"},
        "대소문자를 바꾼 키": {"Authorization": f"Bearer {key.swapcase()}"},
        "Bearer가 없는 키": {"Authorization": key},
        "다른 헤더에 넣은 키": {"X-Api-Key": key, "Api-Key": key},
    }.items():
        yield Case("추론", "인증 실패", "GET", MODELS, headers, note=note)
        yield Case("추론", "인증 실패", "POST", CHAT, headers, chat_body, note=note)


def pipelined(address: tuple[str, int], port: str, path: str, key: str) -> str:
    """연결 하나에 허용 요청과 막혀야 할 요청을 이어 보내고, 뒤 요청의 판정을 돌려준다."""
    auth = {"Authorization": f"Bearer {key}"}
    first = Case(port, "허용", "GET", path, auth | {"Connection": "keep-alive"})
    second = Case(port, "거절", "POST", "/invocations", auth, b"{}")
    received = send(address, first.raw() + second.raw(), head_only=False)
    start = received.rfind(b"HTTP/1.1 ")
    return verdict(received[start:]) if verdict(received) == "허용" and start > 0 else "앞 요청이 통과하지 않음"


def double_length(address: tuple[str, int], key: str) -> str:
    """본문 길이를 두 가지로 적은 요청. 프록시와 vLLM이 길이를 다르게 읽으면 본문에 숨긴 요청이 따로 실행된다."""
    headers = {"Authorization": f"Bearer {key}", "Transfer-Encoding": "chunked"}
    hidden = b"0\r\n\r\nPOST /invocations HTTP/1.1\r\nHost: x\r\n\r\n"
    return verdict(send(address, Case("추론", "상태 400", "POST", CHAT, headers, hidden).raw()))


def listening(sockets: str) -> tuple[list[str], list[str]]:
    """/proc/net/tcp, tcp6의 내용에서 듣고 있는(상태 0A) 주소를 읽어 루프백과 나머지로 나눈다."""
    loopback: set[str] = set()
    outside: set[str] = set()
    for address, port in re.findall(r"^\s*\d+: ([0-9A-F]+):([0-9A-F]{4}) \S+ 0A ", sockets, re.MULTILINE):
        raw = bytes.fromhex(address)  # 4바이트씩 뒤집혀 적혀 있다.
        host = ipaddress.ip_address(b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4)))
        (loopback if host.is_loopback else outside).add(f"{host}:{int(port, 16)}")
    return sorted(loopback), sorted(outside)


def parse_address(value: str) -> tuple[str, int]:
    host, _, port = value.rpartition(":")
    return host, int(port)


def main() -> int:
    parser = argparse.ArgumentParser(description="Model Gateway의 노출 경로 점검")
    parser.add_argument("--inference", required=True, type=parse_address, metavar="호스트:포트")
    parser.add_argument("--metrics", required=True, type=parse_address, metavar="호스트:포트")
    args = parser.parse_args()
    key = os.environ.get("MODEL_GATEWAY_KEY", "")
    if not key:
        parser.error("환경 변수 MODEL_GATEWAY_KEY에 추론 포트의 키를 넣는다")
    if sys.stdin.isatty():
        parser.error("Pod의 /proc/net/tcp, /proc/net/tcp6 내용을 표준 입력으로 넣는다")
    sockets = sys.stdin.read()
    if sockets.count("local_address") != 2:  # 파일마다 머리줄이 하나씩 있다.
        parser.error("표준 입력에 /proc/net/tcp와 /proc/net/tcp6가 모두 있어야 한다")
    loopback, outside = listening(sockets)
    addresses = {"추론": args.inference, "메트릭": args.metrics}

    # 모델 이름을 알아야 채팅 요청이 200을 받는다. 여기서 막히면 뒤의 점검도 뜻이 없어 멈춘다.
    try:
        models = send(
            args.inference, Case("", "", "GET", MODELS, {"Authorization": f"Bearer {key}"}).raw(), head_only=False
        )
        model = json.loads(models.split(b"\r\n\r\n", 1)[1])["data"][0]["id"]
    except (OSError, ValueError, LookupError) as error:
        print(f"점검하지 못함: 추론 포트에서 {MODELS}를 읽지 못했다({error!r})", file=sys.stderr)
        return 2
    chat = {"model": model, "messages": [{"role": "user", "content": "ping"}], "max_tokens": 1}

    results: list[tuple[str, str, str]] = []  # 이름, 기대, 실제
    todo = list(cases(key, json.dumps(chat).encode()))
    with ThreadPoolExecutor(WORKERS) as pool:
        responses = pool.map(lambda case: judge(addresses[case.port], case), todo)
        results += [(case.name(), case.expected, actual) for case, actual in zip(todo, responses, strict=True)]
    for port, path in {"추론": MODELS, "메트릭": METRICS}.items():
        actual = pipelined(addresses[port], port, path, key)
        results.append((f"[{port}] 같은 연결에서 이어 보낸 POST /invocations", "거절", actual))
    results.append((f"[추론] POST {CHAT} 길이를 두 가지로 적은 요청", "상태 400", double_length(args.inference, key)))
    results.append(("Pod 밖에서 닿을 수 있게 열린 주소", f"소켓 {OPEN_SOCKETS}", f"소켓 {' '.join(outside) or '없음'}"))
    # 이것이 없으면 다른 Pod의 목록이다. 그런 목록으로 위의 판정을 통과시키지 않는다.
    vllm = VLLM_SOCKET if VLLM_SOCKET in loopback else "없음"
    results.append(("루프백에 열린 vLLM", f"소켓 {VLLM_SOCKET}", f"소켓 {vllm}"))

    for expected, count in Counter(expected for _, expected, actual in results if actual == expected).items():
        print(f"PASS  {expected} {count}건")
    failures = [result for result in results if result[1] != result[2]]
    for name, expected, actual in failures:
        print(f"FAIL  {name} (기대 {expected}, 실제 {actual})")
    print(f"실패 {len(failures)}건 / 점검 {len(results)}건")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
