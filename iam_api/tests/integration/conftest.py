"""Real PostgreSQL 15 + Redis containers with the project DDL applied.

The API under test connects as ``central_iam_runtime`` exactly as in every
environment; the container superuser is used only to apply DDL and seed data.
"""

import hashlib
import os
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg.types.json import Jsonb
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
from tests.tokens import SigningKey, session_sid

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
    # Through the real migration runner, so it is exercised on every test run.
    from app.ops.migrate import apply_migrations  # noqa: PLC0415

    with psycopg.connect(conninfo, autocommit=True) as conn:
        result = apply_migrations(conn, MIGRATIONS)
        assert result.applied, "no DDL scripts were applied"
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


RATE_LIMIT_SETTINGS = (
    "authorize_per_ip",
    "authorize_per_client",
    "callback_per_ip",
    "admin_per_ip",
    "admin_per_client",
)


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
        # Tests share one Redis and one client address: lift the limits (ADR-040);
        # test_rate_limit.py sets its own.
        **{f"rate_limit_{name}": 1_000_000 for name in RATE_LIMIT_SETTINGS},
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


# ---------------------------------------------------------------- admin fixtures


@dataclass(frozen=True)
class Platform:
    tenant_id: UUID
    key: SigningKey
    dev_key: SigningKey
    identity_provider_id: UUID


def _insert_key(
    conn: psycopg.Connection[Any], key: SigningKey, *, reference: str, status: str
) -> None:
    now = datetime.now(UTC)
    conn.execute(
        "INSERT INTO central_iam.signing_keys "
        "(kid, key_reference, public_jwk, status, published_at, activated_at) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (
            key.kid,
            reference,
            Jsonb(key.public_jwk()),
            status,
            now - timedelta(hours=25),
            now if status == "ACTIVE" else None,
        ),
    )


@pytest.fixture(scope="session")
def platform(pg: PgInfo) -> Iterator[Platform]:
    """The platform tenant plus a real ('akv-key:') ACTIVE key and a dev ('dev-local:') key."""
    tenant_id = uuid4()
    key, dev_key = SigningKey.generate("it-vault-key"), SigningKey.generate("it-dev-key")
    with psycopg.connect(pg.superuser_conninfo(), autocommit=True) as conn, conn.transaction():
        conn.execute(
            "INSERT INTO central_iam.tenants (id, tenant_key, name, status, is_platform_tenant) "
            "VALUES (%s, 'platform', 'Platform', 'ACTIVE', true)",
            (tenant_id,),
        )
        _insert_key(
            conn,
            key,
            reference="akv-key:kv-ciam-test/central-iam-signing/00000000000000000000000000000001",
            status="ACTIVE",
        )
        _insert_key(conn, dev_key, reference="dev-local:it", status="PUBLISHED")
        idp_id, entra_tid = uuid4(), uuid4()
        issuer = f"https://login.microsoftonline.com/{entra_tid}/v2.0"
        conn.execute(
            "INSERT INTO central_iam.identity_providers (id, tenant_id, provider_name, "
            "entra_tenant_id, issuer, authority_url, status) "
            "VALUES (%s, %s, 'Platform Entra ID', %s, %s, %s, 'ACTIVE')",
            (idp_id, tenant_id, entra_tid, issuer, issuer),
        )
    yield Platform(tenant_id=tenant_id, key=key, dev_key=dev_key, identity_provider_id=idp_id)


AdminFactory = Callable[..., UUID]


@pytest.fixture
def make_admin(superuser: psycopg.Connection[Any], platform: Platform) -> AdminFactory:
    def factory(
        *roles: str,
        principal_status: str = "ACTIVE",
        principal_type: str = "HUMAN",
        membership_status: str | None = "ACTIVE",
        membership_expires: datetime | None = None,
        assignment_status: str = "ACTIVE",
        assignment_expires: datetime | None = None,
    ) -> UUID:
        principal = uuid4()
        with superuser.transaction():
            superuser.execute(
                "INSERT INTO central_iam.principals (id, status, principal_type) "
                "VALUES (%s, %s, %s)",
                (principal, principal_status, principal_type),
            )
            if membership_status is not None:
                membership = superuser.execute(
                    "INSERT INTO central_iam.tenant_memberships "
                    "(tenant_id, principal_id, source, status, joined_at, expires_at, "
                    "suspended_at) "
                    "VALUES (%s, %s, 'BOOTSTRAP', %s, now() - interval '2 days', %s, %s) "
                    "RETURNING id",
                    (
                        platform.tenant_id,
                        principal,
                        membership_status,
                        membership_expires,
                        datetime.now(UTC) if membership_status == "SUSPENDED" else None,
                    ),
                ).fetchone()
                assert membership is not None
                # The SSO session the admin's tokens point at (sid, ADR-016).
                superuser.execute(
                    "INSERT INTO central_iam.sso_sessions (tenant_id, principal_id, "
                    "membership_id, identity_provider_id, sid, cookie_digest, authenticated_at, "
                    "auth_time, assurance_level, idle_expires_at, absolute_expires_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, now(), now(), 'MFA', "
                    "now() + interval '2 hours', now() + interval '12 hours')",
                    (
                        platform.tenant_id,
                        principal,
                        membership[0],
                        platform.identity_provider_id,
                        session_sid(principal),
                        hashlib.sha256(principal.bytes).digest(),
                    ),
                )
            for role in roles:
                superuser.execute(
                    "INSERT INTO central_iam.platform_admin_assignments "
                    "(principal_id, admin_role, assignment_source, status, granted_at, "
                    "expires_at, revoked_at) "
                    "VALUES (%s, %s, 'BOOTSTRAP', %s, now() - interval '1 day', %s, %s)",
                    (
                        principal,
                        role,
                        assignment_status,
                        assignment_expires,
                        datetime.now(UTC) if assignment_status == "REVOKED" else None,
                    ),
                )
        return principal

    return factory


class FakeTxtResolver:
    """DNS stand-in: tests publish TXT records into ``records``."""

    def __init__(self) -> None:
        self.records: dict[str, list[str]] = {}
        self.fail = False

    async def txt_records(self, name: str) -> list[str]:
        from app.domains.tenants.dns import DnsLookupError  # noqa: PLC0415

        if self.fail:
            raise DnsLookupError("SERVFAIL")
        return list(self.records.get(name, []))


@dataclass
class AdminApi:
    client: Any
    dns: FakeTxtResolver
    app: Any = None


@pytest.fixture
async def admin_api(runtime_settings: Settings, platform: Platform) -> AsyncIterator[AdminApi]:
    """The real app against the shared database, with a fake DNS resolver."""
    import httpx  # noqa: PLC0415

    from app.main import create_app  # noqa: PLC0415

    app = create_app(runtime_settings)
    dns = FakeTxtResolver()
    app.state.txt_resolver = dns
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield AdminApi(client=client, dns=dns, app=app)


@asynccontextmanager
async def custom_api(pg: PgInfo, redis_url: str, **overrides: Any) -> AsyncIterator[AdminApi]:
    """The real app with settings overrides."""
    import httpx  # noqa: PLC0415

    from app.main import create_app  # noqa: PLC0415

    app = create_app(integration_settings(pg, redis_url, **overrides))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield AdminApi(client=client, dns=FakeTxtResolver(), app=app)


@pytest.fixture
async def pooled_api(pg: PgInfo, redis_url: str, platform: Platform) -> AsyncIterator[AdminApi]:
    """The app with several database connections, so requests really run concurrently."""
    async with custom_api(pg, redis_url, db_pool_max_size=6) as api:
        yield api
