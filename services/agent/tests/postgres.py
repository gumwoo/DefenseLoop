"""control-plane의 마이그레이션을 모두 적용한 시험용 PostgreSQL. 시험과 검색 품질 측정이 함께 쓴다."""

import re
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import psycopg

# 로컬 kind(deploy/overlays/local/postgres.yaml)와 같은 버전이다.
IMAGE = "pgvector/pgvector:0.8.6-pg17"
MIGRATIONS = Path(__file__).parents[2] / "control-plane/src/main/resources/db/migration"


@contextmanager
def migrated_database() -> Iterator[str]:
    """Docker로 띄우고 주소를 준다. 스키마는 `migrated` DB에 있다. 끝나면 컨테이너를 지운다."""
    settings = ["-e", "POSTGRES_USER=test", "-e", "POSTGRES_PASSWORD=test", "-e", "POSTGRES_DB=postgres"]
    container = _docker("run", "-d", "--rm", *settings, "-p", "127.0.0.1::5432", IMAGE)
    try:
        port = _docker("port", container, "5432").splitlines()[0].rsplit(":", 1)[1]
        server = f"postgresql://test:test@127.0.0.1:{port}"
        _wait_until_ready(f"{server}/postgres")
        with psycopg.connect(f"{server}/postgres", autocommit=True) as admin:
            admin.execute("CREATE DATABASE migrated")
        with psycopg.connect(f"{server}/migrated") as conn:
            for path in sorted(MIGRATIONS.glob("V*.sql"), key=_version):
                conn.execute(path.read_bytes())
        yield f"{server}/migrated"
    finally:
        _docker("rm", "-f", container)


def _version(path: Path) -> int:
    found = re.match(r"V(\d+)__", path.name)
    if found is None:
        raise ValueError(f"마이그레이션 이름이 아니다: {path.name}")
    return int(found[1])


def _docker(*args: str) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8")
    if done.returncode != 0:
        raise RuntimeError(f"docker {args[0]} 실패: {done.stderr.strip()}")
    return done.stdout.strip()


def _wait_until_ready(url: str) -> None:
    # 이미지는 처음 켤 때 서버를 한 번 껐다 켠다. 처음 서버는 TCP를 듣지 않아 여기서 연결되지 않는다.
    deadline = time.monotonic() + 60
    while True:
        try:
            psycopg.connect(url, connect_timeout=2).close()
            return
        except psycopg.OperationalError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.3)
