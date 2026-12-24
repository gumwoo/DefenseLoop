import uuid
from collections.abc import Iterator

import psycopg
import pytest
from postgres import migrated_database
from psycopg import sql

from defenseloop_agent.search import Connection, connect


@pytest.fixture(scope="session")
def database() -> Iterator[str]:
    with migrated_database() as url:
        yield url


@pytest.fixture
def database_url(database: str) -> str:
    """시험마다 새 DB를 쓴다. 근거는 지울 수 없게 되어 있어 표를 비워 다시 쓸 수 없다."""
    name = f"t{uuid.uuid4().hex}"
    server = database.removesuffix("/migrated")
    with psycopg.connect(f"{server}/postgres", autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {} TEMPLATE migrated").format(sql.Identifier(name)))
    return f"{server}/{name}"


@pytest.fixture
def conn(database_url: str) -> Iterator[Connection]:
    with connect(database_url) as connection:
        yield connection
