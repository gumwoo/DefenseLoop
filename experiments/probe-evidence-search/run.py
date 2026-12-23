"""근거 검색의 recall@k를 잰다. 방법과 결과는 README.md에 있다.

실행: just knowledge-measure
Docker와 Ollama(bge-m3)가 필요하다. PostgreSQL은 이 스크립트가 띄우고 지운다.
"""

import hashlib
import json
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent
AGENT = HERE.parents[1] / "services/agent"
sys.path.insert(0, str(AGENT / "tests"))

from postgres import IMAGE, migrated_database  # noqa: E402

from defenseloop_agent import search as engine  # noqa: E402
from defenseloop_agent.embeddings import HttpEmbedder  # noqa: E402
from defenseloop_agent.knowledge import load  # noqa: E402

OLLAMA = "http://127.0.0.1:11434"
KS = (1, 3, 5, 8)
Ranking = Callable[[engine.Connection, str, list[float]], list[str]]

# 비교하려고만 만든 낱말 검색. PostgreSQL 기본 기능을 그대로 쓴다.
SIMPLE = """SELECT evidence_id FROM knowledge_chunk JOIN evidence ON id = evidence_id,
                 (SELECT replace(plainto_tsquery('simple', %s)::text, '&', '|')::tsquery AS query) AS q
            WHERE retired_at IS NULL AND to_tsvector('simple', content) @@ query
            ORDER BY ts_rank(to_tsvector('simple', content), query, 1) DESC, evidence_id LIMIT 30"""
# 색인에는 낱말이 있는지만 남으므로, 횟수까지 세는 ts_rank는 위치를 적은 임시 표에서 잰다.
COUNTED = """SELECT evidence_id FROM counted, (SELECT to_tsquery('simple', %s) AS query) AS q
             WHERE keywords @@ query ORDER BY ts_rank(keywords, query, 1) DESC, evidence_id LIMIT 30"""
TRIGRAM = """SELECT evidence_id FROM knowledge_chunk JOIN evidence ON id = evidence_id
             WHERE retired_at IS NULL ORDER BY word_similarity(%s, content) DESC, evidence_id LIMIT 30"""


def ids(conn: engine.Connection, sql: str, text: str) -> list[str]:
    return [row["evidence_id"] for row in conn.execute(sql, [text]).fetchall()]


def words(text: str) -> str:
    return " ".join(engine.tokens(text))


KEYWORD: dict[str, Ranking] = {
    "simple": lambda conn, text, _: ids(conn, SIMPLE, text),
    "pg_trgm": lambda conn, text, _: ids(conn, TRIGRAM, text),
    "두 글자, ts_rank": lambda conn, text, _: ids(conn, COUNTED, " | ".join(engine.tokens(text))),
    "두 글자, 드문 낱말": lambda conn, text, _: engine.by_keyword(conn, text),
}
METHODS: dict[str, Ranking] = {
    "벡터": lambda conn, _, vector: engine.by_vector(conn, vector),
    **{f"낱말({name})": ranking for name, ranking in KEYWORD.items()},
    **{
        f"RRF(벡터 + {name})": lambda conn, text, vector, ranking=ranking: engine.rrf(  # type: ignore[misc]
            [engine.by_vector(conn, vector), ranking(conn, text, vector)]
        )
        for name, ranking in KEYWORD.items()
    },
}


def main() -> None:
    queries = [json.loads(line) for line in (HERE / "queries.jsonl").read_text(encoding="utf-8").splitlines()]
    chunks = load(AGENT / "knowledge")
    by_name = {(c.document, c.name): c.evidence_id for c in chunks}
    names = {id_: list(name) for name, id_ in by_name.items()}
    relevant = {q["id"]: [by_name[(d, n)] for d, n in q["relevant"]] for q in queries}
    embedder = HttpEmbedder(f"{OLLAMA}/v1", "bge-m3")
    gpu_before = gpu_used()

    with migrated_database() as url, engine.connect(url) as conn:
        conn.execute("CREATE EXTENSION pg_trgm")
        embedder.embed(["모델을 메모리에 올린다"])
        started = time.perf_counter()
        indexed = engine.index(conn, embedder, chunks)
        index_seconds = time.perf_counter() - started
        conn.execute("CREATE TEMP TABLE counted (evidence_id TEXT, keywords TSVECTOR)")
        for chunk in chunks:
            conn.execute(
                "INSERT INTO counted VALUES (%s, to_tsvector('simple', %s))", [chunk.evidence_id, words(chunk.content)]
            )

        rows: list[dict[str, Any]] = []
        for q in (q for q in queries if q["kind"] != "incident"):
            vector = embedder.embed([q["text"]]).vectors[0]
            for method, ranking in METHODS.items():
                rows.append(score(q, method, ranking(conn, q["text"], vector), relevant, names))
        latencies = []
        for q in (q for q in queries if q["kind"] == "incident"):
            request = engine.Request(q["method"], q["path"], tuple(q["rules"]), q["blocked"])
            query = engine.incident_query(conn, [request])
            started = time.perf_counter()
            found = engine.search(conn, embedder, query).chunks
            latencies.append(round((time.perf_counter() - started) * 1000))
            row = score(q, "사건 질의", [c.evidence_id for c in found], relevant, names)
            rows.append(row | {"text": query.text, "foundBy": [c.found_by for c in found]})
            # 키로 찾은 것을 빼고, 같은 글을 방법마다 어떻게 찾는지 견준다.
            vector = embedder.embed([query.text]).vectors[0]
            for method, ranking in METHODS.items():
                rows.append(score(q, f"사건 글: {method}", ranking(conn, query.text, vector), relevant, names))
        size = conn.execute("SELECT pg_total_relation_size('knowledge_chunk') AS bytes").fetchone()

    environment = {
        "date": datetime.now().astimezone().date().isoformat(),
        "queriesSha256": sha256((HERE / "queries.jsonl").read_bytes()),
        "snapshot": indexed.snapshot,
        "chunks": len(chunks),
        "postgres": IMAGE,
        "ollama": get("/api/version")["version"],
        "embeddingModel": next(m for m in get("/api/tags")["models"] if m["name"].startswith("bge-m3")),
        "loadedModel": get("/api/ps")["models"],
        "gpuMemoryMiB": {"before": gpu_before, "after": gpu_used()},
        "indexSeconds": round(index_seconds, 1),
        "searchMilliseconds": latencies,
        "knowledgeChunkBytes": size["bytes"] if size else None,
    }
    results = HERE / "results"
    results.mkdir(exist_ok=True)
    write(results / "env.json", json.dumps(environment, ensure_ascii=False, indent=2))
    write(results / "rankings.jsonl", "\n".join(json.dumps(row, ensure_ascii=False) for row in rows))
    write(results / "summary.json", json.dumps(summarize(rows), ensure_ascii=False, indent=2))
    print(json.dumps(summarize(rows), ensure_ascii=False, indent=2))


def score(
    q: dict[str, Any], method: str, ranking: list[str], relevant: dict[str, list[str]], names: dict[str, list[str]]
) -> dict[str, Any]:
    wanted = relevant[q["id"]]
    return {
        "id": q["id"],
        "set": q["set"],
        "kind": q["kind"],
        "method": method,
        "recall": {str(k): sum(id_ in ranking[:k] for id_ in wanted) / len(wanted) for k in KS},
        "ranks": [ranking.index(id_) + 1 if id_ in ranking else None for id_ in wanted],
        "top": [names[id_] for id_ in ranking[:8]],
    }


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """질의마다 구한 recall의 평균. 조정에 쓴 질의(tune)와 확인용 질의(check)를 나누고, 종류마다 따로도 낸다."""
    summary: dict[str, Any] = {}
    for row in rows:
        for group in ("all", row["kind"]):
            summary.setdefault(row["method"], {}).setdefault(row["set"], {}).setdefault(group, []).append(row["recall"])
    return {
        method: {
            name: {
                group: {"queries": len(recalls)}
                | {f"recall@{k}": round(sum(r[str(k)] for r in recalls) / len(recalls), 3) for k in KS}
                for group, recalls in groups.items()
            }
            for name, groups in sets.items()
        }
        for method, sets in summary.items()
    }


def get(path: str) -> Any:
    with urllib.request.urlopen(f"{OLLAMA}{path}") as response:
        return json.load(response)


def gpu_used() -> int:
    command = ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"]
    return int(subprocess.run(command, capture_output=True, text=True, check=True).stdout.split()[0])


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write(path: Path, text: str) -> None:
    path.write_text(text + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
