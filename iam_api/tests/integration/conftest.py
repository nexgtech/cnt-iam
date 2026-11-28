"""Real PostgreSQL 15 + Redis containers with the project DDL applied.

The API under test connects as ``central_iam_runtime`` exactly as in every
environment; the container superuser is used only to apply DDL and seed data.
"""

import os
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
import pytest
from pydantic import SecretStr

# Ryuk (the container reaper) mounts the Docker socket *inside* the Docker VM.
# On Colima/Docker Desktop the host-side socket path does not exist there, so
# point it at the in-VM path. Must be set before testcontainers is imported.
os.environ.setdefault("TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE", "/var/run/docker.sock")

from testcontainers.community.postgres import PostgresContainer
from testcontainers.community.redis import RedisContainer

from app.core.config import Settings
from app.core.database import Database
from tests.conftest import make_settings

MIGRATIONS = Path(__file__).resolve().parents[2] / "migrations"
RUNTIME_PASSWORD = "runtime-integration-test"

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class PgInfo:
    host: str
    port: int
    superuser: str
    superuser_password: str
    dbname: str

    def superuser_conninfo(self) -> str:
        return (
            f"host={self.host} port={self.port} dbname={self.dbname} "
            f"user={self.superuser} password={self.superuser_password} sslmode=disable"
        )


def _apply_ddl(conninfo: str) -> None:
    scripts = sorted(MIGRATIONS.glob("[0-9][0-9][0-9]_*.sql"))
    assert scripts, f"no DDL scripts found in {MIGRATIONS}"
    with psycopg.connect(conninfo, autocommit=True) as conn:
        for script in scripts:
            conn.execute(script.read_text(encoding="utf-8").encode())
        conn.execute(
            psycopg.sql.SQL("ALTER ROLE central_iam_runtime LOGIN PASSWORD {}").format(
                psycopg.sql.Literal(RUNTIME_PASSWORD)
            )
        )


@pytest.fixture(scope="session")
def pg() -> Iterator[PgInfo]:
    with PostgresContainer(
        "postgres:15-alpine",
        username="postgres",
        password="superuser-test",
        dbname="central_iam",
        driver=None,
    ) as container:
        info = PgInfo(
            host=container.get_container_host_ip(),
            port=int(container.get_exposed_port(5432)),
            superuser="postgres",
            superuser_password="superuser-test",
            dbname="central_iam",
        )
        _apply_ddl(info.superuser_conninfo())
        yield info


@pytest.fixture(scope="session")
def redis_url() -> Iterator[str]:
    with RedisContainer("redis:7-alpine") as container:
        host = container.get_container_host_ip()
        port = container.get_exposed_port(6379)
        yield f"redis://{host}:{port}/0"


def integration_settings(pg: PgInfo, redis_url: str, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "postgres_host": pg.host,
        "postgres_port": pg.port,
        "postgres_db": pg.dbname,
        "postgres_password": SecretStr(RUNTIME_PASSWORD),
        "redis_url": SecretStr(redis_url),
        "db_pool_min_size": 1,
        "db_pool_max_size": 1,  # forces connection reuse, so leaks would show up
        "db_connect_timeout_seconds": 5.0,
    }
    values.update(overrides)
    return make_settings(**values)


@pytest.fixture
def runtime_settings(pg: PgInfo, redis_url: str) -> Settings:
    return integration_settings(pg, redis_url)


@pytest.fixture
async def database(runtime_settings: Settings) -> AsyncIterator[Database]:
    db = Database.from_settings(runtime_settings)
    await db.open()
    try:
        yield db
    finally:
        await db.close()


@pytest.fixture
def superuser(pg: PgInfo) -> Iterator[psycopg.Connection[Any]]:
    """Seeding/inspection connection (superuser bypasses RLS)."""
    with psycopg.connect(pg.superuser_conninfo(), autocommit=True) as conn:
        yield conn
