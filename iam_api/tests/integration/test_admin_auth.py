"""Admin authentication and authorization end to end (ADR-029), against real PostgreSQL."""

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from fastapi import APIRouter, Depends

from app.core.config import Settings
from app.core.database import Database
from app.main import create_app
from app.security.admin import AdminPrincipal, Capability, require_admin
from app.security.assurance import AssuranceLevel
from app.security.keys import DatabaseKeyResolver
from tests.integration.conftest import AdminFactory, Platform
from tests.tokens import SigningKey, admin_claims, mint

pytestmark = pytest.mark.integration


probe_router = APIRouter(prefix="/iam/api/v1/admin/test")


@probe_router.post("/tenant-write")
async def tenant_write(
    admin: Annotated[AdminPrincipal, Depends(require_admin(Capability.TENANT_WRITE))],
) -> dict[str, str]:
    return {"principal": str(admin.principal_id)}


@probe_router.post("/idp-write")
async def idp_write(
    admin: Annotated[AdminPrincipal, Depends(require_admin(Capability.IDP_WRITE))],
) -> dict[str, str]:
    return {"principal": str(admin.principal_id)}


@probe_router.post("/tenant-suspend")
async def tenant_suspend(
    admin: Annotated[
        AdminPrincipal, Depends(require_admin(Capability.TENANT_WRITE, high_impact=True))
    ],
) -> dict[str, str]:
    return {"principal": str(admin.principal_id)}


@pytest.fixture
async def client(
    runtime_settings: Settings, platform: Platform
) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(runtime_settings)
    app.include_router(probe_router)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            yield c


def bearer(
    platform: Platform, principal: UUID, *, key: SigningKey | None = None, **claims: Any
) -> dict[str, str]:
    token_claims = admin_claims(
        subject=principal, tenant_id=claims.pop("tenant_id", platform.tenant_id), **claims
    )
    return {"Authorization": f"Bearer {mint(key or platform.key, token_claims)}"}


def last_denial(conn: psycopg.Connection[Any], principal: UUID) -> str | None:
    row = conn.execute(
        "SELECT failure_code FROM central_iam.auth_events WHERE principal_id = %s "
        "AND event_type = 'admin.access_denied' ORDER BY occurred_at DESC LIMIT 1",
        (principal,),
    ).fetchone()
    return None if row is None else str(row[0])


# --- Successful requests


async def test_platform_admin_me(
    client: httpx.AsyncClient, platform: Platform, make_admin: AdminFactory
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    response = await client.get("/iam/api/v1/admin/me", headers=bearer(platform, principal))
    assert response.status_code == 200
    body = response.json()
    assert body["principal_id"] == str(principal)
    assert body["roles"] == ["PLATFORM_ADMIN"]
    assert "tenant.write" in body["capabilities"]
    assert "signing_key.read" not in body["capabilities"]


async def test_dev_signer_key_is_trusted_locally(
    client: httpx.AsyncClient, platform: Platform, make_admin: AdminFactory
) -> None:
    principal = make_admin("AUDITOR")
    response = await client.get(
        "/iam/api/v1/admin/me", headers=bearer(platform, principal, key=platform.dev_key)
    )
    assert response.status_code == 200


async def test_dev_signer_key_is_ignored_when_not_trusted(
    database: Database, platform: Platform
) -> None:
    resolver = DatabaseKeyResolver(database, trust_dev_keys=False)
    assert await resolver.get(platform.key.kid) is not None
    assert await resolver.get(platform.dev_key.kid) is None


# --- Authentication failures: HTTP 401


async def test_missing_token(client: httpx.AsyncClient) -> None:
    response = await client.get("/iam/api/v1/admin/me")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("value", ["Basic dXNlcjpwYXNz", "Bearer", "Bearer a b", "Token abc"])
async def test_wrong_scheme(client: httpx.AsyncClient, value: str) -> None:
    response = await client.get("/iam/api/v1/admin/me", headers={"Authorization": value})
    assert response.status_code == 401
    assert 'error="invalid_request"' in response.headers["www-authenticate"]


async def test_duplicate_authorization_headers(
    client: httpx.AsyncClient, platform: Platform, make_admin: AdminFactory
) -> None:
    token = bearer(platform, make_admin("PLATFORM_ADMIN"))["Authorization"]
    response = await client.get(
        "/iam/api/v1/admin/me", headers=[("Authorization", token), ("Authorization", token)]
    )
    assert response.status_code == 401


async def test_invalid_token_is_generic(client: httpx.AsyncClient, platform: Platform) -> None:
    forged = SigningKey.generate(platform.key.kid)  # same kid, different key
    token = mint(forged, admin_claims(subject=uuid4(), tenant_id=platform.tenant_id))
    response = await client.get(
        "/iam/api/v1/admin/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]
    assert response.json()["detail"] == "The access token is invalid"


async def test_single_factor_requires_step_up(
    client: httpx.AsyncClient, platform: Platform, make_admin: AdminFactory
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    response = await client.get(
        "/iam/api/v1/admin/me",
        headers=bearer(platform, principal, assurance=AssuranceLevel.SINGLE_FACTOR),
    )
    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert 'error="insufficient_user_authentication"' in challenge
    assert 'acr_values="urn:central-iam:assurance:mfa"' in challenge


async def test_high_impact_requires_fresh_authentication(
    client: httpx.AsyncClient, platform: Platform, make_admin: AdminFactory
) -> None:
    principal = make_admin("SECURITY_ADMIN")
    stale = await client.post(
        "/iam/api/v1/admin/test/idp-write",
        headers=bearer(platform, principal, auth_age_seconds=1200),
    )
    assert stale.status_code == 401
    assert 'max_age="900"' in stale.headers["www-authenticate"]
    fresh = await client.post(
        "/iam/api/v1/admin/test/idp-write", headers=bearer(platform, principal, auth_age_seconds=60)
    )
    assert fresh.status_code == 200


async def test_endpoint_level_high_impact_flag(
    client: httpx.AsyncClient, platform: Platform, make_admin: AdminFactory
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    headers = bearer(platform, principal, auth_age_seconds=1200)
    assert (
        await client.post("/iam/api/v1/admin/test/tenant-write", headers=headers)
    ).status_code == 200
    assert (
        await client.post("/iam/api/v1/admin/test/tenant-suspend", headers=headers)
    ).status_code == 401


# --- Authorization failures: HTTP 403


async def test_insufficient_scope(
    client: httpx.AsyncClient, platform: Platform, make_admin: AdminFactory
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    response = await client.post(
        "/iam/api/v1/admin/test/tenant-write",
        headers=bearer(platform, principal, scope="admin.read"),
    )
    assert response.status_code == 403
    assert response.json()["code"] == "INSUFFICIENT_SCOPE"


@pytest.mark.parametrize(
    ("role", "path"),
    [
        ("AUDITOR", "tenant-write"),
        ("PLATFORM_ADMIN", "idp-write"),
        ("SECURITY_ADMIN", "tenant-write"),
    ],
)
async def test_role_matrix_enforced(
    client: httpx.AsyncClient,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
    role: str,
    path: str,
) -> None:
    principal = make_admin(role)
    response = await client.post(
        f"/iam/api/v1/admin/test/{path}", headers=bearer(platform, principal)
    )
    assert response.status_code == 403
    assert response.json()["code"] == "ADMIN_ACCESS_DENIED"
    assert last_denial(superuser, principal) == "role_not_permitted"


@pytest.mark.parametrize(
    ("setup", "reason"),
    [
        ({"principal_status": "DISABLED"}, "principal_inactive"),
        ({"membership_status": None}, "membership_inactive"),
        ({"membership_status": "SUSPENDED"}, "membership_inactive"),
        ({"membership_expires": datetime.now(UTC) - timedelta(minutes=1)}, "membership_inactive"),
        ({"assignment_status": "REVOKED"}, "no_admin_role"),
        ({"assignment_expires": datetime.now(UTC) - timedelta(minutes=1)}, "no_admin_role"),
    ],
)
async def test_inactive_relationships_are_denied_identically(
    client: httpx.AsyncClient,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
    setup: dict[str, Any],
    reason: str,
) -> None:
    principal = make_admin("PLATFORM_ADMIN", **setup)
    response = await client.get("/iam/api/v1/admin/me", headers=bearer(platform, principal))
    assert response.status_code == 403
    # The client sees one generic answer; the reason is only in the auth event.
    assert response.json()["detail"] == "The requested operation is not permitted."
    assert last_denial(superuser, principal) == reason


async def test_principal_without_any_role(
    client: httpx.AsyncClient,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    principal = make_admin()
    response = await client.get("/iam/api/v1/admin/me", headers=bearer(platform, principal))
    assert response.status_code == 403
    assert last_denial(superuser, principal) == "no_admin_role"


async def test_token_for_another_tenant_is_denied(
    client: httpx.AsyncClient,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    response = await client.get(
        "/iam/api/v1/admin/me", headers=bearer(platform, principal, tenant_id=uuid4())
    )
    assert response.status_code == 403
    assert last_denial(superuser, principal) == "not_platform_tenant"


async def test_revocation_takes_effect_on_next_request(
    client: httpx.AsyncClient,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    headers = bearer(platform, principal)  # same, still-valid token for both requests
    assert (await client.get("/iam/api/v1/admin/me", headers=headers)).status_code == 200
    superuser.execute(
        "UPDATE central_iam.platform_admin_assignments SET status = 'REVOKED', revoked_at = now() "
        "WHERE principal_id = %s",
        (principal,),
    )
    assert (await client.get("/iam/api/v1/admin/me", headers=headers)).status_code == 403


async def test_non_console_client_is_denied(
    client: httpx.AsyncClient,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    response = await client.get(
        "/iam/api/v1/admin/me", headers=bearer(platform, principal, client_id="some-other-app")
    )
    assert response.status_code == 403
    assert last_denial(superuser, principal) == "admin_client_not_allowed"


async def test_service_principal_cannot_administer(
    client: httpx.AsyncClient,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    principal = make_admin("PLATFORM_ADMIN", principal_type="SERVICE")
    response = await client.get("/iam/api/v1/admin/me", headers=bearer(platform, principal))
    assert response.status_code == 403
    assert last_denial(superuser, principal) == "principal_not_human"


# --- The token's SSO session (ADR-016, Blueprint Sprint 2)

ME = "/iam/api/v1/admin/me"


def end_session(conn: psycopg.Connection[Any], principal: UUID, change: str) -> None:
    conn.execute(
        f"UPDATE central_iam.sso_sessions SET {change} WHERE principal_id = %s",  # noqa: S608 - test literals
        (principal,),
    )


@pytest.mark.parametrize(
    "change",
    [
        "status = 'REVOKED', revoked_at = now()",
        "status = 'EXPIRED'",
        "idle_expires_at = now() - interval '1 second'",
        "authenticated_at = now() - interval '13 hours', "
        "absolute_expires_at = now() - interval '1 second', "
        "idle_expires_at = now() - interval '2 seconds'",
    ],
    ids=["revoked", "expired", "idle", "absolute"],
)
async def test_ending_the_session_ends_admin_access_now(
    client: httpx.AsyncClient,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
    change: str,
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    headers = bearer(platform, principal)  # a still-valid token
    assert (await client.get(ME, headers=headers)).status_code == 200
    end_session(superuser, principal, change)
    response = await client.get(ME, headers=headers)
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]
    assert last_denial(superuser, principal) == "session_ended"


@pytest.mark.parametrize("sid", [None, "sid-of-nobody-00000000000000"], ids=["missing", "unknown"])
async def test_a_token_needs_a_live_session(
    client: httpx.AsyncClient,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
    sid: str | None,
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    response = await client.get(ME, headers=bearer(platform, principal, sid=sid))
    assert response.status_code == 401
    assert last_denial(superuser, principal) == "session_ended"


async def test_another_admins_session_is_not_enough(
    client: httpx.AsyncClient,
    platform: Platform,
    make_admin: AdminFactory,
) -> None:
    from tests.tokens import session_sid  # noqa: PLC0415

    me, other = make_admin("PLATFORM_ADMIN"), make_admin("PLATFORM_ADMIN")
    response = await client.get(ME, headers=bearer(platform, me, sid=session_sid(other)))
    assert response.status_code == 401


async def test_lost_role_is_still_403_before_the_session_check(
    client: httpx.AsyncClient,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    principal = make_admin("PLATFORM_ADMIN", assignment_status="REVOKED")
    end_session(superuser, principal, "status = 'REVOKED', revoked_at = now()")
    response = await client.get(ME, headers=bearer(platform, principal))
    assert response.status_code == 403
