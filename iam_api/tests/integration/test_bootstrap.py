"""Platform bootstrap against a fresh database (the shared test DB already has a platform)."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from psycopg import sql

from app.core.config import Environment, build_conninfo
from app.main import create_app
from app.ops.bootstrap import AdminSpec, BootstrapError, BootstrapPlan, run_bootstrap
from app.ops.migrate import apply_migrations
from app.security.admin import AdminRole
from devtools.dev_token import open_session
from tests.integration.conftest import MIGRATIONS, PgInfo, _insert_key, integration_settings
from tests.tokens import SigningKey, admin_claims, mint

pytestmark = pytest.mark.integration

MIGRATOR_PASSWORD = "migrator-integration-test"
ENTRA_TID = UUID("cccccccc-0000-4000-8000-000000000001")


@dataclass(frozen=True)
class FreshDb:
    name: str
    pg: PgInfo

    def conninfo(self, user: str, password: str) -> str:
        return build_conninfo(
            host=self.pg.host,
            port=self.pg.port,
            dbname=self.name,
            user=user,
            password=password,
            sslmode="disable",
        )

    def superuser(self) -> psycopg.Connection[Any]:
        return psycopg.connect(
            self.conninfo(self.pg.superuser, self.pg.superuser_password), autocommit=True
        )

    def migrator(self) -> psycopg.Connection[Any]:
        return psycopg.connect(
            self.conninfo("central_iam_migrator", MIGRATOR_PASSWORD), autocommit=True
        )


@pytest.fixture
def fresh_db(pg: PgInfo, superuser: psycopg.Connection[Any]) -> Iterator[FreshDb]:
    name = f"bootstrap_{uuid4().hex[:10]}"
    superuser.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    db = FreshDb(name=name, pg=pg)
    with db.superuser() as conn:
        apply_migrations(conn, MIGRATIONS)
        conn.execute(
            sql.SQL("ALTER ROLE central_iam_migrator LOGIN PASSWORD {}").format(
                sql.Literal(MIGRATOR_PASSWORD)
            )
        )
    yield db
    superuser.execute("ALTER ROLE central_iam_migrator NOLOGIN PASSWORD NULL")
    superuser.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


def local_plan(*admins: AdminSpec) -> BootstrapPlan:
    return BootstrapPlan(
        environment=Environment.LOCAL,
        entra_tenant_id=ENTRA_TID,
        admins=admins or (AdminSpec.parse(f"{uuid4()}::Ada Admin"),),
        release="it-1",
        assurance_context_map={"c1": "MFA"},
    )


def test_bootstrap_creates_platform_and_admins(fresh_db: FreshDb) -> None:
    pa, sa = uuid4(), uuid4()
    plan = local_plan(
        AdminSpec(oid=pa, roles=frozenset({AdminRole.PLATFORM_ADMIN})),
        AdminSpec(oid=sa, roles=frozenset({AdminRole.SECURITY_ADMIN, AdminRole.AUDITOR})),
    )
    with fresh_db.migrator() as conn:
        result = run_bootstrap(conn, plan)

    with fresh_db.superuser() as su:
        tenant = su.execute(
            "SELECT tenant_key, status, is_platform_tenant FROM central_iam.tenants WHERE id = %s",
            (result.platform_tenant_id,),
        ).fetchone()
        assert tenant == ("platform", "ACTIVE", True)
        idp = su.execute(
            "SELECT issuer, status, assurance_context_map FROM central_iam.identity_providers "
            "WHERE id = %s",
            (result.identity_provider_id,),
        ).fetchone()
        assert idp == (
            f"https://login.microsoftonline.com/{ENTRA_TID}/v2.0",
            "ACTIVE",
            {"c1": "MFA"},
        )
        policy = su.execute(
            "SELECT policy_config->>'membership_mode', policy_config->>'minimum_assurance' "
            "FROM central_iam.tenant_policies WHERE tenant_id = %s AND status = 'ACTIVE'",
            (result.platform_tenant_id,),
        ).fetchone()
        assert policy == ("PREPROVISIONED", "MFA")

        by_oid = {a.oid: a for a in result.admins}
        for oid, roles in ((pa, ["PLATFORM_ADMIN"]), (sa, ["AUDITOR", "SECURITY_ADMIN"])):
            principal = by_oid[oid].principal_id
            ident = su.execute(
                "SELECT subject FROM central_iam.external_identities WHERE principal_id = %s",
                (principal,),
            ).fetchone()
            assert ident == (str(oid),)
            member = su.execute(
                "SELECT source, status FROM central_iam.tenant_memberships WHERE principal_id = %s",
                (principal,),
            ).fetchone()
            assert member == ("BOOTSTRAP", "ACTIVE")
            got = su.execute(
                "SELECT array_agg(admin_role ORDER BY admin_role) FROM "
                "central_iam.platform_admin_assignments "
                "WHERE principal_id = %s AND status = 'ACTIVE'",
                (principal,),
            ).fetchone()
            assert got == (roles,)

        audit = su.execute(
            "SELECT action, count(*) FROM central_iam.audit_events "
            "WHERE actor_type = 'SYSTEM' AND actor_reference = 'bootstrap:it-1' "
            "GROUP BY action ORDER BY action"
        ).fetchall()
        assert dict(audit) == {
            "identity_provider.create": 1,
            "platform_admin_assignment.create": 3,
            "principal.create": 2,
            "tenant.create": 1,
            "tenant_policy.create": 1,
        }
        outbox = su.execute("SELECT count(*) FROM central_iam.audit_export_outbox").fetchone()
        assert outbox == (8,)


def test_second_run_is_refused(fresh_db: FreshDb) -> None:
    with fresh_db.migrator() as conn:
        run_bootstrap(conn, local_plan())
        with pytest.raises(BootstrapError, match="already bootstrapped"):
            run_bootstrap(conn, local_plan())
    with fresh_db.superuser() as su:
        assert su.execute("SELECT count(*) FROM central_iam.principals").fetchone() == (1,)


def test_failure_rolls_everything_back(fresh_db: FreshDb) -> None:
    # The same oid twice under the same issuer violates the unique (issuer, subject)
    # key on the second admin, after the tenant and first admin were inserted.
    oid = uuid4()
    plan = local_plan(
        AdminSpec(oid=oid, roles=frozenset({AdminRole.PLATFORM_ADMIN})),
        AdminSpec(oid=uuid4(), roles=frozenset({AdminRole.SECURITY_ADMIN})),
    )
    duplicate = BootstrapPlan(
        environment=plan.environment,
        entra_tenant_id=plan.entra_tenant_id,
        release=plan.release,
        admins=(plan.admins[0], AdminSpec(oid=oid, roles=frozenset({AdminRole.AUDITOR}))),
    )
    object.__setattr__(duplicate, "validate", lambda: None)  # bypass the pre-check on purpose
    with fresh_db.migrator() as conn, pytest.raises(psycopg.errors.UniqueViolation):
        run_bootstrap(conn, duplicate)
    with fresh_db.superuser() as su:
        for table in ("tenants", "principals", "platform_admin_assignments"):
            row = su.execute(
                sql.SQL("SELECT count(*) FROM central_iam.{}").format(sql.Identifier(table))
            ).fetchone()
            assert row == (0,), table
        assert su.execute("SELECT count(*) FROM central_iam.audit_events").fetchone() == (0,)


def test_runtime_role_cannot_bootstrap(fresh_db: FreshDb, pg: PgInfo) -> None:
    from tests.integration.conftest import RUNTIME_PASSWORD  # noqa: PLC0415

    with (
        psycopg.connect(
            fresh_db.conninfo("central_iam_runtime", RUNTIME_PASSWORD), autocommit=True
        ) as conn,
        pytest.raises(psycopg.errors.InsufficientPrivilege, match="SYSTEM"),
    ):
        run_bootstrap(conn, local_plan())
    with fresh_db.superuser() as su:
        assert su.execute("SELECT count(*) FROM central_iam.tenants").fetchone() == (0,)


async def test_bootstrapped_admin_can_call_admin_api(fresh_db: FreshDb, redis_url: str) -> None:
    with fresh_db.migrator() as conn:
        result = run_bootstrap(conn, local_plan())
    key = SigningKey.generate("it-bootstrap-key")
    with fresh_db.superuser() as su:
        _insert_key(su, key, reference="dev-local:it-bootstrap", status="ACTIVE")

    settings = integration_settings(fresh_db.pg, redis_url, postgres_db=fresh_db.name)
    app = create_app(settings)
    admin = result.admins[0]
    with fresh_db.superuser() as su:
        sid = open_session(su, tenant_id=result.platform_tenant_id, principal_id=admin.principal_id)
    token = mint(
        key,
        admin_claims(subject=admin.principal_id, tenant_id=result.platform_tenant_id, sid=sid),
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.get(
                "/iam/api/v1/admin/me", headers={"Authorization": f"Bearer {token}"}
            )
    assert response.status_code == 200
    assert response.json()["roles"] == ["PLATFORM_ADMIN", "SECURITY_ADMIN"]
