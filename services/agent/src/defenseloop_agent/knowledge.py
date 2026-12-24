"""근거 문서를 조각으로 읽는다. 문서 형식은 knowledge/README.md에 있다."""

import hashlib
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

MARKDOWN_DOCUMENTS = ("aws-managed-rules", "app-routes", "response-guide")
CRS_DOCUMENT = "crs-rules"
KEYS_LINE = "찾을 키:"


@dataclass(frozen=True)
class Chunk:
    document: str
    name: str
    document_version: str
    source_ref: str
    keys: tuple[str, ...]
    content: str

    @property
    def content_sha256(self) -> str:
        return hashlib.sha256(self.content.encode()).hexdigest()

    @property
    def evidence_id(self) -> str:
        """출처나 내용이 바뀌면 ID도 바뀐다. 모델이 그대로 옮겨 적는 값이라 ASCII만 쓴다."""
        digest = hashlib.sha256(f"{self.name}\n{self.source_ref}\n{self.content}".encode()).hexdigest()
        return f"ev-doc-{self.document}-{digest[:12]}"


def load(directory: Path) -> list[Chunk]:
    chunks = list(_crs_rules(directory / f"{CRS_DOCUMENT}.jsonl"))
    for document in MARKDOWN_DOCUMENTS:
        chunks += _markdown(document, directory / f"{document}.md")
    names = [(c.document, c.name) for c in chunks]
    if len(set(names)) != len(names):
        raise ValueError(f"제목이 같은 조각이 있다: {sorted({n for n in names if names.count(n) > 1})}")
    return chunks


def _crs_rules(path: Path) -> Iterator[Chunk]:
    header, *rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    for row in rows:
        yield Chunk(CRS_DOCUMENT, row["name"], header["version"], row["sourceRef"], tuple(row["keys"]), row["content"])


def _markdown(document: str, path: Path) -> Iterator[Chunk]:
    """`##` 제목 하나가 조각 하나다. 첫 제목 앞의 글은 문서 소개라 넣지 않는다."""
    text = path.read_text(encoding="utf-8")
    version = f"sha256-{hashlib.sha256(text.encode()).hexdigest()[:12]}"
    for section in re.split(r"^## ", text, flags=re.MULTILINE)[1:]:
        name, _, body = section.partition("\n")
        keys: tuple[str, ...] = ()
        lines = []
        for line in body.strip().splitlines():
            if line.startswith(KEYS_LINE):
                keys = tuple(re.findall(r"`([^`]+)`", line))
            else:
                lines.append(line)
        # 사람이 고르기 쉽게 규칙 이름과 경로는 본문에도 남긴다.
        named = [key.partition(":")[2] for key in keys]
        content = "\n".join([name.strip(), *([f"대상: {', '.join(named)}"] if named else []), *lines]).strip()
        source_ref = f"services/agent/knowledge/{path.name}#{name.strip()}"
        yield Chunk(document, name.strip(), version, source_ref, keys, re.sub(r"\n{2,}", "\n", content))
