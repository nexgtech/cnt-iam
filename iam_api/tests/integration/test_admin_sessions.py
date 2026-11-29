"""Session search and revocation admin API (Sprint 1 step 11)."""

from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest

from tests.integration.conftest import AdminApi, AdminFactory, Platform
from tests.integration.test_admin_applications import active_app, seed_app_session
from tests.integration.test_admin_federation import active_idp, new_tenant
from tests.integration.test_admin_tenants import auth, last_audit

pytestmark = pytest.mark.integration

TENANTS = "/iam/api/v1/admin/tenants"


@pytest.fixture
def both(platform: Platform, make_admin: AdminFactory) -> dict[str, str]:
    return auth(platform, make_admin("PLATFORM_ADMIN", "SECURITY_ADMIN"))


async def tenant_with_sessions(
    api: AdminApi, headers: dict[str, str], conn: psycopg.Connection[Any], count: int = 2
) -> tuple[str, list[dict[str, UUID]]]:
    tenant_id = await new_tenant(api, headers)
    await active_idp(api, headers, tenant_id)
    app = await active_app(api, headers, backchannel_logout_uri="https://localhost:3443/bcl")
    return tenant_id, [seed_app_session(conn, tenant_id, app["id"]) for _ in range(count)]


def sso_status(conn: psycopg.Connection[Any], sso_id: UUID) -> str:
    row = conn.execute(
        "SELECT status FROM central_iam.sso_sessions WHERE id = %s", (sso_id,)
    ).fetchone()
    assert row is not None
    return str(row[0])


async def revoke(api: AdminApi, headers: dict[str, str], tenant_id: str, **body: Any) -> Any:
    return await api.client.post(
        f"{TENANTS}/{tenant_id}/sessions/revoke",
        json={"reason": "incident", **body},
        headers=headers,
    )


async def test_search_sessions(
    admin_api: AdminApi,
    both: dict[str, str],
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    tenant_id, seeded = await tenant_with_sessions(admin_api, both, superuser)
    auditor = auth(platform, make_admin("AUDITOR"))
    response = await admin_api.client.get(f"{TENANTS}/{tenant_id}/sessions", headers=auditor)
    assert response.status_code == 200, response.text
    items = response.json()["items"]
    assert {i["id"] for i in items} == {str(s["sso"]) for s in seeded}
    assert all(len(i["applications"]) == 1 and i["status"] == "ACTIVE" for i in items)
    assert "cookie_digest" not in response.text

    one = await admin_api.client.get(
        f"{TENANTS}/{tenant_id}/sessions",
        params={"principal_id": str(seeded[0]["principal"])},
        headers=auditor,
    )
    assert [i["id"] for i in one.json()["items"]] == [str(seeded[0]["sso"])]

    superuser.execute(
        "UPDATE central_iam.sso_sessions SET idle_expires_at = now() - interval '1 minute' WHERE id = %s",
        (seeded[1]["sso"],),
    )
    expired = await admin_api.client.get(
        f"{TENANTS}/{tenant_id}/sessions", params={"status": "EXPIRED"}, headers=auditor
    )
    assert [i["id"] for i in expired.json()["items"]] == [str(seeded[1]["sso"])]

    page = (
        await admin_api.client.get(
            f"{TENANTS}/{tenant_id}/sessions", params={"limit": 1}, headers=auditor
        )
    ).json()
    assert len(page["items"]) == 1 and page["next_cursor"]

    pa = auth(platform, make_admin("PLATFORM_ADMIN"))
    assert (
        await admin_api.client.get(f"{TENANTS}/{tenant_id}/sessions", headers=pa)
    ).status_code == 403


async def test_revoke_one_session(
    admin_api: AdminApi, both: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id, (target, other) = await tenant_with_sessions(admin_api, both, superuser)
    response = await revoke(admin_api, both, tenant_id, sso_session_id=str(target["sso"]))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["scope"] == "session" and body["revoked_sso_sessions"] == 1
    assert body["queued_logout_notifications"] == 1
    assert sso_status(superuser, target["sso"]) == "REVOKED"
    assert sso_status(superuser, other["sso"]) == "ACTIVE"
    app_session = superuser.execute(
        "SELECT status FROM central_iam.application_sessions WHERE id = %s",
        (target["app_session"],),
    ).fetchone()
    assert app_session == ("REVOKED",)
    event = last_audit(superuser, target["sso"], "session.revoke_session")
    assert (
        event is not None and event[2] == UUID(tenant_id) and event[5]["revoked_sso_sessions"] == 1
    )


async def test_revoke_one_persons_sessions(
    admin_api: AdminApi, both: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id, (target, other) = await tenant_with_sessions(admin_api, both, superuser)
    response = await revoke(admin_api, both, tenant_id, principal_id=str(target["principal"]))
    assert response.status_code == 200 and response.json()["scope"] == "principal"
    assert sso_status(superuser, target["sso"]) == "REVOKED"
    assert sso_status(superuser, other["sso"]) == "ACTIVE"


async def test_revoke_whole_tenant_only(
    admin_api: AdminApi, both: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id, seeded = await tenant_with_sessions(admin_api, both, superuser)
    other_tenant, other_seeded = await tenant_with_sessions(admin_api, both, superuser, count=1)
    response = await revoke(admin_api, both, tenant_id, all_sessions=True)
    assert response.status_code == 200 and response.json()["scope"] == "tenant"
    assert response.json()["revoked_sso_sessions"] == 2
    assert all(sso_status(superuser, s["sso"]) == "REVOKED" for s in seeded)
    assert sso_status(superuser, other_seeded[0]["sso"]) == "ACTIVE"
    assert other_tenant != tenant_id


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"all_sessions": True, "principal_id": "7d2c5a1e-4b8f-4f5e-9a3c-1f0e6d7b8a90"},
        {"all_sessions": False},
        {"all_sessions": True, "reason": "x"},
    ],
)
async def test_revoke_validation(
    admin_api: AdminApi, both: dict[str, str], body: dict[str, Any]
) -> None:
    tenant_id = await new_tenant(admin_api, both)
    response = await admin_api.client.post(
        f"{TENANTS}/{tenant_id}/sessions/revoke", json={"reason": "incident", **body}, headers=both
    )
    assert response.status_code == 422


async def test_revoke_is_tenant_isolated_and_high_impact(
    admin_api: AdminApi,
    both: dict[str, str],
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    tenant_id, seeded = await tenant_with_sessions(admin_api, both, superuser, count=1)
    other_tenant = await new_tenant(admin_api, both)
    cross = await revoke(admin_api, both, other_tenant, sso_session_id=str(seeded[0]["sso"]))
    assert cross.status_code == 404  # another tenant's session is invisible (RLS)
    assert sso_status(superuser, seeded[0]["sso"]) == "ACTIVE"
    assert (
        await revoke(admin_api, both, tenant_id, sso_session_id=str(uuid4()))
    ).status_code == 404

    sa_id = make_admin("SECURITY_ADMIN")
    stale = await revoke(
        admin_api, auth(platform, sa_id, auth_age_seconds=3600), tenant_id, all_sessions=True
    )
    assert stale.status_code == 401 and 'max_age="900"' in stale.headers["www-authenticate"]
    pa = await revoke(
        admin_api, auth(platform, make_admin("PLATFORM_ADMIN")), tenant_id, all_sessions=True
    )
    assert pa.status_code == 403
    assert sso_status(superuser, seeded[0]["sso"]) == "ACTIVE"
