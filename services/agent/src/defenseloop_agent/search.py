"""근거 문서를 색인하고 찾는다. 설계는 docs/design/evidence-search.md에 있다.

찾는 순서는 두 단계다. 규칙 ID와 경로는 키로 정확히 찾고, 남은 자리는 벡터 검색과 낱말 검색의 순위를
RRF로 합쳐 채운다. 벡터와 낱말은 색인 없이 모두 비교한다.
"""

import argparse
import hashlib
import json
import os
import re
from collections.abc import Collection, Iterable, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, LiteralString

import psycopg
from psycopg.rows import dict_row

from defenseloop_agent.crs_rules import UNCLASSIFIED_FAMILIES
from defenseloop_agent.embeddings import Embedder, configured
from defenseloop_agent.knowledge import Chunk, load

SOURCE = "KNOWLEDGE"
LIMIT = 8
SEARCHED_AT_LEAST = 3
"""키로 찾은 조각이 많아도 검색으로 채우는 자리. 규칙 설명이 대응 기준을 모두 밀어내지 않게 한다."""
CANDIDATES = 30
RRF_K = 60
CONNECT_SECONDS = 5

Connection = psycopg.Connection[dict[str, Any]]


@dataclass(frozen=True)
class Indexed:
    added: int
    kept: int
    retired: int
    snapshot: str


@dataclass(frozen=True)
class Found:
    evidence_id: str
    document: str
    name: str
    document_version: str
    source_ref: str
    collected_at: datetime
    content: str
    found_by: Literal["key", "search"]


@dataclass(frozen=True)
class SearchResult:
    snapshot: str
    embedding_model: str
    chunks: tuple[Found, ...]

    def not_provided(self, cited: Iterable[str]) -> list[str]:
        """모델이 인용한 문서 근거 ID 가운데 이 검색 결과에 없는 것."""
        provided = {chunk.evidence_id for chunk in self.chunks}
        return sorted(set(cited) - provided)


@dataclass(frozen=True)
class Request:
    """사건의 요청 하나. 요청자가 쓴 값(쿼리, 본문, 걸린 값)은 받지 않는다."""

    method: str
    path: str
    rule_ids: tuple[str, ...]
    blocked: bool


@dataclass(frozen=True)
class Query:
    text: str
    keys: tuple[str, ...] = ()


def connect(url: str) -> Connection:
    # 자동 커밋이 아니면 앞선 조회가 연 트랜잭션 안에서 search가 격리 수준을 정하지 못한다.
    return psycopg.connect(url, row_factory=dict_row, autocommit=True, connect_timeout=CONNECT_SECONDS)


def index(conn: Connection, embedder: Embedder, chunks: Sequence[Chunk]) -> Indexed:
    """문서 전체를 받아 색인을 맞춘다. 그대로인 조각은 두고, 바뀐 것은 새로 넣고, 빠진 것은 닫는다."""
    if not chunks:
        raise ValueError("색인할 조각이 없다")
    wanted = {chunk.evidence_id: chunk for chunk in chunks}
    if len(wanted) != len(chunks):
        raise ValueError("근거 ID가 같은 조각이 있다")
    # 모델이 바뀌었는지는 서버의 답으로만 안다.
    model = embedder.embed([chunks[0].content]).model
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('knowledge_chunk'))")
        rows = conn.execute("SELECT evidence_id, embedding_model, retired_at FROM knowledge_chunk").fetchall()
        current = {r["evidence_id"] for r in rows if r["retired_at"] is None and r["embedding_model"] == model}
        active = {r["evidence_id"] for r in rows if r["retired_at"] is None}
        retired = active - wanted.keys()
        conn.execute(
            "UPDATE knowledge_chunk SET retired_at = now() WHERE evidence_id = ANY(%s)",
            [list(retired)],
        )
        missing = [chunk for id_, chunk in wanted.items() if id_ not in current]
        if missing:
            _insert(conn, embedder, model, missing)
        # 낱말을 나누는 방법이 바뀌었을 수 있어 낱말은 늘 다시 쓴다.
        for id_ in wanted.keys() & current:
            conn.execute(
                """UPDATE knowledge_chunk SET document_version = %s, keys = %s, keywords = %s::tsvector
                   WHERE evidence_id = %s""",
                [wanted[id_].document_version, list(wanted[id_].keys), _tsvector(wanted[id_].content), id_],
            )
        return Indexed(len(missing), len(wanted) - len(missing), len(retired), _snapshot(conn)[0])


def _insert(conn: Connection, embedder: Embedder, model: str, chunks: Sequence[Chunk]) -> None:
    embedded = embedder.embed([chunk.content for chunk in chunks])
    if embedded.model != model:
        raise ValueError(f"임베딩 모델이 도중에 바뀌었다: {model}, {embedded.model}")
    collected_at = datetime.now(UTC)
    for chunk, vector in zip(chunks, embedded.vectors, strict=True):
        # 되돌린 문서는 전에 넣은 근거를 다시 쓴다. 근거는 고칠 수 없다.
        conn.execute(
            """INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at)
               VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (id) DO NOTHING""",
            [chunk.evidence_id, SOURCE, chunk.source_ref, chunk.content, chunk.content_sha256, collected_at],
        )
        stored = conn.execute("SELECT content FROM evidence WHERE id = %s", [chunk.evidence_id]).fetchone()
        if stored is None or stored["content"] != chunk.content:
            raise ValueError(f"근거 ID {chunk.evidence_id}가 다른 내용에 쓰였다")
        conn.execute(
            """INSERT INTO knowledge_chunk (evidence_id, document, name, document_version, keys, keywords,
                                            embedding, embedding_model)
               VALUES (%s, %s, %s, %s, %s, %s::tsvector, %s::vector, %s)
               ON CONFLICT (evidence_id) DO UPDATE
                   SET document_version = excluded.document_version, keys = excluded.keys,
                       keywords = excluded.keywords, embedding = excluded.embedding,
                       embedding_model = excluded.embedding_model, indexed_at = now(), retired_at = NULL""",
            [
                chunk.evidence_id,
                chunk.document,
                chunk.name,
                chunk.document_version,
                list(chunk.keys),
                _tsvector(chunk.content),
                _vector(vector),
                embedded.model,
            ],
        )


def search(conn: Connection, embedder: Embedder, query: Query, limit: int = LIMIT) -> SearchResult:
    if limit <= SEARCHED_AT_LEAST:
        raise ValueError(f"결과는 {SEARCHED_AT_LEAST}개보다 많아야 한다. 키로 찾은 것이 들어갈 자리가 없다.")
    embedded = embedder.embed([query.text])
    with conn.transaction():
        # 색인이 바뀌는 중에도 한 시점의 문서만 본다.
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        snapshot, model = _snapshot(conn)
        if model != embedded.model:
            raise ValueError(f"색인은 {model}로 만들었는데 임베딩 서버는 {embedded.model}이다. 다시 색인한다.")
        ranked = rrf([by_vector(conn, embedded.vectors[0]), by_keyword(conn, query.text)])
        keyed = _by_key(conn, query.keys)
        # 자리가 모자라 빠진 키 조각이 검색 몫으로 다시 들어오지 않게, 자르기 전의 것을 모두 뺀다.
        searched = [id_ for id_ in ranked if id_ not in keyed]
        searched = searched[: max(SEARCHED_AT_LEAST, limit - len(keyed))]
        chosen = [*keyed[: limit - len(searched)], *searched]
        return SearchResult(snapshot, model, tuple(_read(conn, chosen, set(keyed))))


def rrf(rankings: Iterable[Sequence[str]]) -> list[str]:
    """순위만 합친다. 벡터 거리와 낱말 점수는 단위가 달라 더할 수 없다."""
    scores: dict[str, float] = {}
    for ranking in rankings:
        for rank, id_ in enumerate(ranking, start=1):
            scores[id_] = scores.get(id_, 0) + 1 / (RRF_K + rank)
    return sorted(scores, key=lambda id_: (-scores[id_], id_))


def by_vector(conn: Connection, vector: Sequence[float], limit: int = CANDIDATES) -> list[str]:
    return _ids(
        conn,
        """SELECT evidence_id FROM knowledge_chunk WHERE retired_at IS NULL
           ORDER BY embedding <=> %s::vector, evidence_id LIMIT %s""",
        [_vector(vector), limit],
    )


def by_keyword(conn: Connection, text: str, limit: int = CANDIDATES) -> list[str]:
    """드문 낱말이 맞을수록 앞에 둔다. ts_rank는 '규칙'처럼 거의 모든 조각에 있는 낱말도 똑같이 센다.

    소수는 더하는 순서에 따라 끝자리가 달라진다.
    순서를 정하지 않으면 점수가 같은 두 조각의 앞뒤가 실행 계획에 따라 바뀐다.
    """
    return _ids(
        conn,
        """WITH active AS (SELECT evidence_id, keywords FROM knowledge_chunk WHERE retired_at IS NULL),
                word AS (SELECT query, (SELECT count(*) FROM active WHERE keywords @@ query) AS chunks
                         FROM (SELECT quote_literal(token)::tsquery AS query FROM unnest(%s::text[]) AS token) AS asked)
           SELECT evidence_id FROM (
               SELECT evidence_id, sum(ln((SELECT count(*) FROM active)::float / chunks) ORDER BY chunks) AS score
               FROM active JOIN word ON keywords @@ query
               GROUP BY evidence_id) AS scored
           WHERE score > 0
           ORDER BY score DESC, evidence_id
           LIMIT %s""",
        [list(dict.fromkeys(tokens(text))), limit],
    )


def tokens(text: str) -> list[str]:
    """영문과 숫자는 통째로, 한글은 두 글자씩 나눈다. 그래야 '규칙은'과 '규칙'이 같은 낱말에서 만난다."""
    found: list[str] = []
    for word in re.findall(r"[a-z0-9]+|[가-힣]+", text.lower()):
        if word.isascii() or len(word) == 1:
            found.append(word)
        else:
            found += [word[i : i + 2] for i in range(len(word) - 1)]
    return found


def incident_query(conn: Connection, requests: Sequence[Request]) -> Query:
    """사건의 요청으로 질의를 만든다. 요청자가 쓴 글은 넣지 않는다. 경로는 등록된 틀에 맞는지만 본다.

    규칙과 기능의 설명은 키로 찾는다. 글에는 상황만 적는다. 규칙 이름까지 적으면 비슷한 규칙의 설명이
    남은 자리를 채워 대응 기준이 밀려난다.
    """
    if not requests:
        raise ValueError("요청이 없다")
    rows = conn.execute("SELECT unnest(keys) AS key FROM knowledge_chunk WHERE retired_at IS NULL").fetchall()
    known = sorted({row["key"] for row in rows})
    routes = [key for key in known if key.startswith("route:")]
    paths = dict.fromkeys(key for r in requests for key in routes if route_matches(key, r.method, r.path))
    rules = dict.fromkeys(f"rule:{id_}" for r in requests for id_ in r.rule_ids if f"rule:{id_}" in known)
    unclassified = [key for key in rules if key.removeprefix("rule:")[:3] in UNCLASSIFIED_FAMILIES]
    # 뒤쪽은 자리가 모자라면 빠진다. 경로가 많거나 나누지 않은 규칙이 함께 걸려도 공격을 찾은 규칙은 남긴다.
    keys = [*list(paths)[:1], *(key for key in rules if key not in unclassified), *list(paths)[1:], *unclassified]
    outcomes = {request.blocked for request in requests}
    outcome = "막았다" if outcomes == {True} else "통과시켰다" if outcomes == {False} else "일부만 막았다"
    matched = "규칙에 걸린" if any(request.rule_ids for request in requests) else "규칙에 걸리지 않은"
    return Query(f"{matched} 요청을 WAF가 {outcome}. 어떤 대응을 고르는가?", tuple(keys))


def route_matches(key: str, method: str, path: str) -> bool:
    """`route:GET /ftp/{file*}`처럼 적은 키와 요청이 맞는지. `{이름}`은 한 조각, `{이름*}`은 여러 조각이다."""
    route_method, _, template = key.removeprefix("route:").partition(" ")
    parts = re.split(r"(\{\w+\*?\})", template)
    pattern = "".join(
        ("[^/]+" if not part.endswith("*}") else ".+") if part.startswith("{") else re.escape(part) for part in parts
    )
    # Express는 경로의 대소문자와 끝의 빗금을 가리지 않는다.
    return method == route_method and re.fullmatch(f"{pattern}/?", path, re.IGNORECASE) is not None


def _by_key(conn: Connection, keys: Sequence[str]) -> list[str]:
    """키를 준 순서대로 찾는다. 키 하나에 조각이 여럿이면 규칙·경로 설명이 먼저다."""
    return _ids(
        conn,
        """SELECT evidence_id FROM (
               SELECT DISTINCT ON (evidence_id) evidence_id, document, position
               FROM unnest(%s::text[]) WITH ORDINALITY AS wanted (key, position)
                        JOIN knowledge_chunk ON retired_at IS NULL AND wanted.key = ANY (keys)
               ORDER BY evidence_id, position) AS found
           ORDER BY position, document = 'response-guide', evidence_id""",
        [list(keys)],
    )


def _read(conn: Connection, ids: Sequence[str], keyed: Collection[str]) -> list[Found]:
    rows = conn.execute(
        """SELECT evidence_id, document, name, document_version, source_ref, collected_at, content
           FROM knowledge_chunk JOIN evidence ON evidence.id = evidence_id
           WHERE evidence_id = ANY (%s)""",
        [list(ids)],
    ).fetchall()
    found = {row["evidence_id"]: row for row in rows}
    return [Found(**found[id_], found_by="key" if id_ in keyed else "search") for id_ in ids]


def _snapshot(conn: Connection) -> tuple[str, str]:
    """지금 찾을 수 있는 조각 전체의 버전과 임베딩 모델. 같은 버전이면 같은 문서에서 찾은 것이다."""
    rows = conn.execute(
        "SELECT evidence_id, embedding_model FROM knowledge_chunk WHERE retired_at IS NULL ORDER BY evidence_id"
    ).fetchall()
    models = sorted({row["embedding_model"] for row in rows})
    if len(models) != 1:
        raise ValueError(f"색인의 임베딩 모델이 하나가 아니다: {models}. 다시 색인한다.")
    ids = "\n".join([models[0], *(row["evidence_id"] for row in rows)])
    return f"knowledge-{hashlib.sha256(ids.encode()).hexdigest()[:12]}", models[0]


def _ids(conn: Connection, sql: LiteralString, params: Sequence[object]) -> list[str]:
    return [row["evidence_id"] for row in conn.execute(sql, params).fetchall()]


def _vector(vector: Sequence[float]) -> str:
    return json.dumps(list(vector))


def _tsvector(content: str) -> str:
    """낱말이 있는지만 남긴다. 낱말은 영문, 숫자, 한글뿐이라 따옴표를 막을 필요가 없다."""
    return " ".join(f"'{token}'" for token in dict.fromkeys(tokens(content)))


def main() -> None:
    parser = argparse.ArgumentParser(description="근거 문서를 색인하고 찾는다")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("index", help="문서를 색인한다").add_argument("directory", type=Path)
    commands.add_parser("search", help="글로 찾는다").add_argument("text")
    args = parser.parse_args()

    embedder = configured()
    with connect(os.environ["DATABASE_URL"]) as conn:
        if args.command == "index":
            print(json.dumps(asdict(index(conn, embedder, load(args.directory)))))
        else:
            result = search(conn, embedder, Query(args.text))
            print(json.dumps(asdict(result), ensure_ascii=False, indent=2, default=str))


if __name__ == "__main__":
    main()
