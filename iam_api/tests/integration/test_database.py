"""Tenant context, RLS and audit behaviour through the application's database layer."""

from collections.abc import Iterator
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg import errors

from app.core.config import PRIVILEGED_DB_ROLES, Settings
from app.core.database import Database, UnsafeDatabaseRoleError
from tests.integration.conftest import RUNTIME_PASSWORD, PgInfo, integration_settings

pytestmark = pytest.mark.integration


class Seed:
    """Two tenants, each with one member; plus a platform admin principal."""

    def __init__(self) -> None:
        self.tenant_a, self.tenant_b = uuid4(), uuid4()
        self.member_a, self.member_b, self.admin = uuid4(), uuid4(), uuid4()


@pytest.fixture
def seed(superuser: psycopg.Connection[Any]) -> Iterator[Seed]:
    s = Seed()
    with superuser.transaction():
        for tenant, key in ((s.tenant_a, "a"), (s.tenant_b, "b")):
            superuser.execute(
                "INSERT INTO central_iam.tenants (id, tenant_key, name, status) "
                "VALUES (%s, %s, %s, 'ACTIVE')",
                (tenant, f"it-{key}-{tenant.hex[:8]}", f"Tenant {key}"),
            )
        for principal in (s.member_a, s.member_b, s.admin):
            superuser.execute("INSERT INTO central_iam.principals (id) VALUES (%s)", (principal,))
        for tenant, principal in ((s.tenant_a, s.member_a), (s.tenant_b, s.member_b)):
            superuser.execute(
                "INSERT INTO central_iam.tenant_memberships (tenant_id, principal_id, source) "
                "VALUES (%s, %s, 'PREPROVISIONED')",
                (tenant, principal),
            )
    yield s


async def _member_ids(db: Database, tenant: UUID) -> set[UUID]:
    async with db.tenant_transaction(tenant) as conn:
        cur = await conn.execute("SELECT principal_id FROM central_iam.tenant_memberships")
        return {row["principal_id"] for row in await cur.fetchall()}


async def test_runtime_role_is_verified_and_ready(database: Database) -> None:
    await database.verify_runtime_role()
    assert await database.is_ready()


async def test_tenant_transaction_sees_only_its_tenant(database: Database, seed: Seed) -> None:
    assert await _member_ids(database, seed.tenant_a) == {seed.member_a}
    assert await _member_ids(database, seed.tenant_b) == {seed.member_b}


async def test_cross_tenant_write_is_rejected(database: Database, seed: Seed) -> None:
    with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):
        async with database.tenant_transaction(seed.tenant_a, seed.admin) as conn:
            await conn.execute(
                "INSERT INTO central_iam.tenant_memberships (tenant_id, principal_id, source) "
                "VALUES (%s, %s, 'PREPROVISIONED')",
                (seed.tenant_b, seed.admin),
            )


async def test_context_does_not_leak_to_next_transaction(database: Database, seed: Seed) -> None:
    # The pool has exactly one connection, so both blocks reuse it.
    assert await _member_ids(database, seed.tenant_a) == {seed.member_a}
    async with database.platform_transaction() as conn:
        cur = await conn.execute("SELECT count(*) AS n FROM central_iam.tenant_memberships")
        assert await cur.fetchone() == {"n": 0}


async def test_session_level_settings_are_reset_when_connection_returns(
    database: Database, seed: Seed
) -> None:
    # Simulate a bug that sets tenant context at session level (is_local = false).
    async with database.tenant_transaction(seed.tenant_a) as conn:
        await conn.execute("SELECT set_config('app.tenant_id', %s, false)", (str(seed.tenant_b),))
    async with database._pool.connection() as conn:
        row = await (await conn.execute("SELECT central_iam.current_tenant_id() AS t")).fetchone()
    assert row == {"t": None}


async def test_exception_rolls_back_the_transaction(database: Database, seed: Seed) -> None:
    extra = uuid4()
    with pytest.raises(RuntimeError, match="abort"):
        async with database.platform_transaction(seed.admin) as conn:
            await conn.execute("INSERT INTO central_iam.principals (id) VALUES (%s)", (extra,))
            raise RuntimeError("abort")
    async with database.platform_transaction() as conn:
        cur = await conn.execute("SELECT 1 FROM central_iam.principals WHERE id = %s", (extra,))
        assert await cur.fetchone() is None


async def test_mutation_and_audit_commit_atomically(
    database: Database, seed: Seed, superuser: psycopg.Connection[Any]
) -> None:
    async with database.tenant_transaction(seed.tenant_a, seed.admin) as conn:
        await conn.execute(
            "UPDATE central_iam.tenant_memberships SET status_reason = 'reviewed' "
            "WHERE principal_id = %s",
            (seed.member_a,),
        )
        cur = await conn.execute(
            "SELECT central_iam.record_audit_event('PLATFORM_ADMIN', 'membership.update', "
            "'tenant_membership', %s, 'SUCCESS') AS id",
            (seed.member_a,),
        )
        event_id = (await cur.fetchone() or {})["id"]
    row = superuser.execute(
        "SELECT e.tenant_id, e.actor_principal_id, o.delivery_status "
        "FROM central_iam.audit_events e JOIN central_iam.audit_export_outbox o "
        "ON o.audit_event_id = e.id WHERE e.id = %s",
        (event_id,),
    ).fetchone()
    assert row == (seed.tenant_a, seed.admin, "PENDING")


async def test_audit_requires_actor_context(database: Database, seed: Seed) -> None:
    with pytest.raises(errors.InsufficientPrivilege, match="actor context"):
        async with database.tenant_transaction(seed.tenant_a) as conn:
            await conn.execute(
                "SELECT central_iam.record_audit_event('PLATFORM_ADMIN', 'x', 'y', NULL, 'SUCCESS')"
            )


async def test_runtime_cannot_write_audit_tables_directly(database: Database, seed: Seed) -> None:
    with pytest.raises(errors.InsufficientPrivilege):
        async with database.tenant_transaction(seed.tenant_a, seed.admin) as conn:
            await conn.execute(
                "INSERT INTO central_iam.audit_events (actor_type, actor_reference, action, "
                "resource_type, outcome) VALUES ('SYSTEM', 'x', 'a', 'b', 'SUCCESS')"
            )


async def test_unknown_tenant_context_is_rejected(database: Database) -> None:
    with pytest.raises(errors.NoDataFound, match="unknown tenant"):
        async with database.tenant_transaction(uuid4()):
            pass


@pytest.mark.parametrize("attribute", ["SUPERUSER", "BYPASSRLS"])
async def test_privileged_login_is_refused(
    pg: PgInfo, redis_url: str, superuser: psycopg.Connection[Any], attribute: str
) -> None:
    role = f"it_unsafe_{attribute.lower()}_{uuid4().hex[:6]}"
    superuser.execute(
        psycopg.sql.SQL("CREATE ROLE {} LOGIN PASSWORD 'unsafe-test' " + attribute).format(
            psycopg.sql.Identifier(role)
        )
    )
    superuser.execute(
        psycopg.sql.SQL("GRANT CONNECT ON DATABASE central_iam TO {}").format(
            psycopg.sql.Identifier(role)
        )
    )
    settings = integration_settings(
        pg, redis_url, postgres_user=role, postgres_password="unsafe-test"
    )
    db = Database.from_settings(settings)
    await db.open()
    try:
        with pytest.raises(UnsafeDatabaseRoleError, match="bypass row-level security"):
            await db.verify_runtime_role()
        assert not await db.is_ready()
    finally:
        await db.close()


@pytest.mark.parametrize("privileged_role", PRIVILEGED_DB_ROLES)
@pytest.mark.parametrize("inherit", ["INHERIT", "NOINHERIT"])
async def test_login_with_privileged_membership_is_refused(
    pg: PgInfo,
    redis_url: str,
    superuser: psycopg.Connection[Any],
    privileged_role: str,
    inherit: str,
) -> None:
    # Membership alone is unsafe: even NOINHERIT lets the login SET ROLE, and the
    # tenant resolver's BYPASSRLS applies once the session switches to it.
    role = f"it_member_{uuid4().hex[:8]}"
    ident = psycopg.sql.Identifier(role)
    superuser.execute(
        psycopg.sql.SQL("CREATE ROLE {} LOGIN PASSWORD 'member-test' " + inherit).format(ident)
    )
    superuser.execute(psycopg.sql.SQL("GRANT CONNECT ON DATABASE central_iam TO {}").format(ident))
    superuser.execute(
        psycopg.sql.SQL("GRANT {} TO {}").format(psycopg.sql.Identifier(privileged_role), ident)
    )
    settings = integration_settings(
        pg, redis_url, postgres_user=role, postgres_password="member-test"
    )
    db = Database.from_settings(settings)
    await db.open()
    try:
        with pytest.raises(UnsafeDatabaseRoleError, match=f"member of {privileged_role}"):
            await db.verify_runtime_role()
        assert not await db.is_ready()
    finally:
        await db.close()


async def test_member_of_resolver_could_really_bypass_rls(
    pg: PgInfo, superuser: psycopg.Connection[Any]
) -> None:
    # Demonstrates why the membership check matters: with RLS forced and no
    # tenant context, SET ROLE to the resolver still sees every tenant's rows.
    role = f"it_resolver_member_{uuid4().hex[:8]}"
    ident = psycopg.sql.Identifier(role)
    superuser.execute(psycopg.sql.SQL("CREATE ROLE {} LOGIN PASSWORD 'm' NOINHERIT").format(ident))
    superuser.execute(psycopg.sql.SQL("GRANT CONNECT ON DATABASE central_iam TO {}").format(ident))
    superuser.execute(psycopg.sql.SQL("GRANT central_iam_tenant_resolver TO {}").format(ident))
    tenant_id, domain = uuid4(), f"bypass-{uuid4().hex[:8]}.example.com"
    with superuser.transaction():
        superuser.execute(
            "INSERT INTO central_iam.tenants (id, tenant_key, name) VALUES (%s, %s, 'Bypass demo')",
            (tenant_id, f"it-bypass-{tenant_id.hex[:8]}"),
        )
        superuser.execute(
            "INSERT INTO central_iam.tenant_domains (tenant_id, domain) VALUES (%s, %s)",
            (tenant_id, domain),
        )
    count_sql = "SELECT count(*) FROM central_iam.tenant_domains WHERE domain = %s"

    def conninfo(user: str, password: str) -> str:
        return (
            f"host={pg.host} port={pg.port} dbname={pg.dbname} "
            f"user={user} password={password} sslmode=disable"
        )

    # The runtime role, with no tenant context, sees nothing (RLS forced).
    with psycopg.connect(conninfo("central_iam_runtime", RUNTIME_PASSWORD)) as runtime:
        assert runtime.execute(count_sql, (domain,)).fetchone() == (0,)

    # A login that is merely a member of the resolver can switch role and read it.
    with psycopg.connect(conninfo(role, "m"), autocommit=True) as conn:
        conn.execute("SET ROLE central_iam_tenant_resolver")
        assert conn.execute(count_sql, (domain,)).fetchone() == (1,)


async def test_unreachable_database_is_not_ready(runtime_settings: Settings) -> None:
    settings = runtime_settings.model_copy(
        update={"postgres_port": 1, "db_connect_timeout_seconds": 1.0}
    )
    db = Database.from_settings(settings)
    await db.open()
    try:
        assert not await db.is_ready()
    finally:
        await db.close()


def test_credential_limit_holds_for_concurrent_writers(
    pg: PgInfo, superuser: psycopg.Connection[Any]
) -> None:
    """Migration 012: the trigger alone (no API lock) keeps at most two ACTIVE credentials
    when two transactions insert at the same time."""
    import threading  # noqa: PLC0415
    import time  # noqa: PLC0415

    from psycopg.types.json import Jsonb  # noqa: PLC0415

    app_id = uuid4()
    insert = (
        "INSERT INTO central_iam.application_credentials "
        "(application_id, credential_type, kid, public_jwk, expires_at) "
        "VALUES (%s, 'PUBLIC_JWK', %s, %s, now() + interval '30 days')"
    )
    jwk = Jsonb({"kty": "RSA", "n": "AQAB", "e": "AQAB"})
    superuser.execute(
        "INSERT INTO central_iam.applications (id, client_id, name, owner_reference, "
        "application_type, client_auth_method, grant_types) VALUES (%s, %s, 'Race', 'team', "
        "'WEB', 'PRIVATE_KEY_JWT', ARRAY['authorization_code'])",
        (app_id, f"race-{app_id.hex[:12]}"),
    )
    superuser.execute(insert, (app_id, "k1", jwk))  # one ACTIVE already

    first = psycopg.connect(pg.superuser_conninfo())
    second = psycopg.connect(pg.superuser_conninfo())
    outcome: dict[str, BaseException | None] = {}
    try:
        first.execute(insert, (app_id, "k2", jwk))  # holds the application row lock
        second_pid = second.info.backend_pid

        def write_second() -> None:
            try:
                second.execute(insert, (app_id, "k3", jwk))
                second.commit()
                outcome["error"] = None
            except psycopg.Error as exc:
                second.rollback()
                outcome["error"] = exc

        worker = threading.Thread(target=write_second)
        worker.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:  # wait until the second writer is blocked on the lock
            row = superuser.execute(
                "SELECT wait_event_type FROM pg_stat_activity WHERE pid = %s", (second_pid,)
            ).fetchone()
            if row and row[0] == "Lock":
                break
            time.sleep(0.05)
        else:
            pytest.fail("the second writer never waited for the first: no exclusive lock")
        first.commit()
        worker.join(timeout=10)
    finally:
        first.close()
        second.close()

    assert isinstance(outcome.get("error"), errors.CheckViolation)
    active = superuser.execute(
        "SELECT count(*) FROM central_iam.application_credentials "
        "WHERE application_id = %s AND status = 'ACTIVE'",
        (app_id,),
    ).fetchone()
    assert active == (2,)
