"""Ollama를 `localhost`로 부를 때와 `127.0.0.1`로 부를 때 걸리는 시간을 견준다(TS-006).

실행: uv run --project services/agent python experiments/probe-evidence-search/localhost.py
Ollama(bge-m3)가 떠 있어야 한다. 결과는 results/localhost.json에 남는다.
"""

import json
import platform
import socket
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

from defenseloop_agent.embeddings import HttpEmbedder

HERE = Path(__file__).parent
PORT = 11434
REPEATS = 10
TEXT = "WAF가 요청을 통과시켰다."


def embed_once(embedder: HttpEmbedder) -> float:
    started = time.perf_counter()
    embedder.embed([TEXT])
    return since(started)


def connect_once(host: str, port: int) -> tuple[str, float]:
    started = time.perf_counter()
    try:
        socket.create_connection((host, port), timeout=10).close()
        return "연결됨", since(started)
    except OSError as e:
        return type(e).__name__, since(started)


def since(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 1)


def closed_port() -> int:
    """아무도 듣지 않는 포트. 잠깐 열었다 닫아 번호만 얻는다."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


def main() -> None:
    embedders = {host: HttpEmbedder(f"http://{host}:{PORT}/v1", "bge-m3") for host in ("localhost", "127.0.0.1")}
    embedders["127.0.0.1"].embed([TEXT])  # 모델을 메모리에 올린다

    embed: dict[str, list[float]] = {host: [] for host in embedders}
    for _ in range(REPEATS):  # 번갈아 재서 한쪽만 느린 때에 걸리지 않게 한다
        for host, embedder in embedders.items():
            embed[host].append(embed_once(embedder))

    connections = []
    for host, port, what in (
        ("127.0.0.1", PORT, "Ollama"),
        ("::1", PORT, "Ollama"),
        ("127.0.0.1", closed_port(), "아무도 듣지 않는 포트"),
    ):
        tries = [connect_once(host, port) for _ in range(REPEATS)]
        connections.append(
            {
                "host": host,
                "target": what,
                "outcome": sorted({outcome for outcome, _ in tries}),
                "milliseconds": [elapsed for _, elapsed in tries],
            }
        )

    with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/version") as response:
        ollama = json.load(response)["version"]
    result = {
        "date": datetime.now().astimezone().date().isoformat(),
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "ollama": ollama,
        "localhostAddresses": [info[4][0] for info in socket.getaddrinfo("localhost", PORT, type=socket.SOCK_STREAM)],
        "embedMilliseconds": embed,
        "connect": connections,
    }
    text = json.dumps(result, ensure_ascii=False, indent=2)
    (HERE / "results/localhost.json").write_text(text + "\n", encoding="utf-8", newline="\n")
    print(text)


if __name__ == "__main__":
    main()
