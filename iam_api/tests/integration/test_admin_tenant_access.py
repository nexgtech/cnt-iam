"""Tenant application access and user assignments admin API (Sprint 1 step 6)."""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest

from tests.integration.conftest import AdminApi, AdminFactory, Platform
from tests.integration.test_admin_applications import (
    APPS,
    active_app,
    add_jwk,
    create,
    seed_app_session,
    set_status,
)
from tests.integration.test_admin_federation import active_idp, add_member, new_tenant
from tests.integration.test_admin_tenants import auth, last_audit

pytestmark = pytest.mark.integration

TENANTS = "/iam/api/v1/admin/tenants"


@pytest.fixture
def admin_id(make_admin: AdminFactory) -> UUID:
    return make_admin("PLATFORM_ADMIN", "SECURITY_ADMIN")


@pytest.fixture
def admin(platform: Platform, admin_id: UUID) -> dict[str, str]:
    return auth(platform, admin_id)


def access_url(tenant_id: str, app_id: str) -> str:
    return f"{TENANTS}/{tenant_id}/applications/{app_id}"


async def tenant_with_idp(api: AdminApi, headers: dict[str, str]) -> str:
    tenant_id = await new_tenant(api, headers)
    await active_idp(api, headers, tenant_id)
    return tenant_id


async def grant(
    api: AdminApi, headers: dict[str, str], tenant_id: str, app_id: str, **body: Any
) -> Any:
    return await api.client.put(access_url(tenant_id, app_id), json=body, headers=headers)


async def access_etag(api: AdminApi, headers: dict[str, str], tenant_id: str, app_id: str) -> str:
    response = await api.client.get(access_url(tenant_id, app_id), headers=headers)
    assert response.status_code == 200, response.text
    return str(response.headers["etag"])


async def patch(
    api: AdminApi, headers: dict[str, str], tenant_id: str, app_id: str, **body: Any
) -> Any:
    return await api.client.patch(
        access_url(tenant_id, app_id),
        json=body,
        headers={**headers, "If-Match": await access_etag(api, headers, tenant_id, app_id)},
    )


def session_status(conn: psycopg.Connection[Any], app_session: UUID) -> tuple[Any, ...] | None:
    return conn.execute(
        "SELECT a.status, s.status FROM central_iam.application_sessions a "
        "JOIN central_iam.sso_sessions s ON s.id = a.sso_session_id WHERE a.id = %s",
        (app_session,),
    ).fetchone()


# ---------------------------------------------------------------- grant


async def test_grant_access(
    admin_api: AdminApi,
    admin: dict[str, str],
    admin_id: UUID,
    superuser: psycopg.Connection[Any],
) -> None:
    tenant_id = await tenant_with_idp(admin_api, admin)
    app = await active_app(admin_api, admin)
    response = await grant(admin_api, admin, tenant_id, app["id"])
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "ACTIVE"
    assert body["client_id"] == app["client_id"]
    assert body["granted_by"] == body["approved_by"] == str(admin_id)
    assert body["assignment_required"] is False
    assert response.headers["etag"] == '"1"'
    event = last_audit(superuser, body["id"], "tenant_application.grant")
    assert event is not None and event[0] == "SUCCESS" and event[2] == UUID(tenant_id)

    listed = (
        await admin_api.client.get(f"{TENANTS}/{tenant_id}/applications", headers=admin)
    ).json()
    assert [item["application_id"] for item in listed] == [app["id"]]

    again = await grant(admin_api, admin, tenant_id, app["id"])
    assert again.status_code == 428
    active = await admin_api.client.put(
        access_url(tenant_id, app["id"]), json={}, headers={**admin, "If-Match": '"1"'}
    )
    assert active.status_code == 409 and active.json()["code"] == "ACCESS_ALREADY_GRANTED"


async def test_roles(
    admin_api: AdminApi, admin: dict[str, str], platform: Platform, make_admin: AdminFactory
) -> None:
    tenant_id = await tenant_with_idp(admin_api, admin)
    app = await active_app(admin_api, admin)
    assert (await grant(admin_api, admin, tenant_id, app["id"])).status_code == 201
    for role in ("AUDITOR", "SECURITY_ADMIN"):
        headers = auth(platform, make_admin(role))
        assert (
            await admin_api.client.get(access_url(tenant_id, app["id"]), headers=headers)
        ).status_code == 200
        assert (
            await admin_api.client.get(
                f"{access_url(tenant_id, app['id'])}/assignments", headers=headers
            )
        ).status_code == 200
        assert (
            await patch(admin_api, headers, tenant_id, app["id"], assignment_required=True)
        ).status_code == 403
        member = str(uuid4())
        assert (
            await admin_api.client.put(
                f"{access_url(tenant_id, app['id'])}/assignments/{member}", headers=headers
            )
        ).status_code == 403


async def test_grant_preconditions(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await tenant_with_idp(admin_api, admin)
    assert (await grant(admin_api, admin, tenant_id, str(uuid4()))).status_code == 404
    assert (await grant(admin_api, admin, str(uuid4()), str(uuid4()))).status_code == 404

    retired = await active_app(admin_api, admin)
    assert (await set_status(admin_api, admin, retired["id"], "RETIRED")).status_code == 200
    blocked = await grant(admin_api, admin, tenant_id, retired["id"])
    assert blocked.status_code == 409 and blocked.json()["code"] == "APPLICATION_RETIRED"
    failure = last_audit(superuser, retired["id"], "tenant_application.grant")
    assert failure is not None and failure[0] == "FAILURE"

    app = await active_app(admin_api, admin)
    superuser.execute(
        "UPDATE central_iam.tenants SET status = 'SUSPENDED' WHERE id = %s", (tenant_id,)
    )
    suspended = await grant(admin_api, admin, tenant_id, app["id"])
    assert suspended.status_code == 409 and suspended.json()["code"] == "TENANT_NOT_AVAILABLE"

    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    other = await tenant_with_idp(admin_api, admin)
    assert (await grant(admin_api, admin, other, app["id"], expires_at=past)).status_code == 422


async def test_service_application_only_in_its_bound_tenant(
    admin_api: AdminApi, admin: dict[str, str]
) -> None:
    bound = await new_tenant(admin_api, admin)
    other = await new_tenant(admin_api, admin)
    response = await admin_api.client.post(
        APPS,
        json={
            "name": "Sync",
            "owner_reference": "data",
            "application_type": "SERVICE",
            "service_tenant_id": bound,
        },
        headers=admin,
    )
    app = response.json()
    mismatch = await grant(admin_api, admin, other, app["id"])
    assert mismatch.status_code == 409 and mismatch.json()["code"] == "SERVICE_TENANT_MISMATCH"

    pending = (await admin_api.client.get(access_url(bound, app["id"]), headers=admin)).json()
    assert pending["status"] == "PENDING"
    # PENDING can't be suspended; it can only be granted (PUT) or revoked.
    invalid = await patch(admin_api, admin, bound, app["id"], status="SUSPENDED", reason="not yet")
    assert invalid.status_code == 409 and invalid.json()["code"] == "INVALID_ACCESS_TRANSITION"
    granted = await admin_api.client.put(
        access_url(bound, app["id"]),
        json={},
        headers={**admin, "If-Match": await access_etag(admin_api, admin, bound, app["id"])},
    )
    assert granted.status_code == 200 and granted.json()["status"] == "ACTIVE"

    member = (await admin_api.client.get(f"{TENANTS}/{bound}/memberships", headers=admin)).json()
    service_membership = next(
        m
        for m in (member["items"] if isinstance(member, dict) else member)
        if m["membership_type"] == "SERVICE"
    )
    not_applicable = await admin_api.client.put(
        f"{access_url(bound, app['id'])}/assignments/{service_membership['id']}", headers=admin
    )
    assert not_applicable.status_code == 409


# ---------------------------------------------------------------- status changes


async def test_suspend_needs_step_up_and_ends_sessions_in_that_tenant_only(
    admin_api: AdminApi,
    admin: dict[str, str],
    platform: Platform,
    admin_id: UUID,
    superuser: psycopg.Connection[Any],
) -> None:
    app = await active_app(admin_api, admin)
    tenant_a = await tenant_with_idp(admin_api, admin)
    tenant_b = await tenant_with_idp(admin_api, admin)
    for tenant_id in (tenant_a, tenant_b):
        assert (await grant(admin_api, admin, tenant_id, app["id"])).status_code == 201
    in_a = seed_app_session(superuser, tenant_a, app["id"])
    in_b = seed_app_session(superuser, tenant_b, app["id"])

    stale = auth(platform, admin_id, auth_age_seconds=3600)
    step_up = await patch(
        admin_api, stale, tenant_a, app["id"], status="SUSPENDED", reason="incident"
    )
    assert step_up.status_code == 401
    assert 'max_age="900"' in step_up.headers["www-authenticate"]

    response = await patch(
        admin_api, admin, tenant_a, app["id"], status="SUSPENDED", reason="incident"
    )
    assert response.status_code == 200, response.text
    assert response.json()["access"]["status"] == "SUSPENDED"
    assert response.json()["revoked_application_sessions"] == 1
    assert session_status(superuser, in_a["app_session"]) == ("REVOKED", "ACTIVE")  # SSO stays
    assert session_status(superuser, in_b["app_session"]) == ("ACTIVE", "ACTIVE")  # other tenant

    resumed = await patch(admin_api, admin, tenant_a, app["id"], status="ACTIVE", reason="resolved")
    assert resumed.status_code == 200 and resumed.json()["access"]["status"] == "ACTIVE"

    revoked = await patch(
        admin_api, admin, tenant_a, app["id"], status="REVOKED", reason="contract ended"
    )
    body = revoked.json()["access"]
    assert body["status"] == "REVOKED" and body["revocation_reason"] == "contract ended"
    assert body["revoked_at"] is not None
    frozen = await patch(admin_api, admin, tenant_a, app["id"], assignment_required=True)
    assert frozen.status_code == 409 and frozen.json()["code"] == "ACCESS_REVOKED"
    back = await patch(admin_api, admin, tenant_a, app["id"], status="ACTIVE", reason="again")
    assert back.status_code == 409 and back.json()["code"] == "INVALID_ACCESS_TRANSITION"

    regrant = await admin_api.client.put(
        access_url(tenant_a, app["id"]),
        json={"assignment_required": True},
        headers={**admin, "If-Match": await access_etag(admin_api, admin, tenant_a, app["id"])},
    )
    assert regrant.status_code == 200
    assert regrant.json()["status"] == "ACTIVE" and regrant.json()["revoked_at"] is None


async def test_patch_validation(admin_api: AdminApi, admin: dict[str, str]) -> None:
    tenant_id = await tenant_with_idp(admin_api, admin)
    app = await active_app(admin_api, admin)
    await grant(admin_api, admin, tenant_id, app["id"])
    url = access_url(tenant_id, app["id"])
    missing = await admin_api.client.patch(url, json={"assignment_required": True}, headers=admin)
    assert missing.status_code == 428
    stale = await admin_api.client.patch(
        url, json={"assignment_required": True}, headers={**admin, "If-Match": '"9"'}
    )
    assert stale.status_code == 412
    no_reason = await patch(admin_api, admin, tenant_id, app["id"], status="SUSPENDED")
    assert no_reason.status_code == 422
    empty = await patch(admin_api, admin, tenant_id, app["id"])
    assert empty.status_code == 422
    future = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    expiring = await patch(admin_api, admin, tenant_id, app["id"], expires_at=future)
    assert expiring.status_code == 200 and expiring.json()["access"]["expires_at"] is not None
    cleared = await patch(admin_api, admin, tenant_id, app["id"], expires_at=None)
    assert cleared.json()["access"]["expires_at"] is None


async def test_expired_access_reads_as_expired_and_can_be_granted_again(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await tenant_with_idp(admin_api, admin)
    app = await active_app(admin_api, admin)
    await grant(admin_api, admin, tenant_id, app["id"])
    superuser.execute(
        "UPDATE central_iam.application_tenant_access SET expires_at = now() - interval '1 minute', "
        "granted_at = now() - interval '1 day' WHERE tenant_id = %s AND application_id = %s",
        (tenant_id, app["id"]),
    )
    read = (await admin_api.client.get(access_url(tenant_id, app["id"]), headers=admin)).json()
    assert read["status"] == "EXPIRED"
    regrant = await admin_api.client.put(
        access_url(tenant_id, app["id"]),
        json={},
        headers={**admin, "If-Match": await access_etag(admin_api, admin, tenant_id, app["id"])},
    )
    assert regrant.status_code == 200 and regrant.json()["status"] == "ACTIVE"


async def test_access_is_tenant_isolated(admin_api: AdminApi, admin: dict[str, str]) -> None:
    tenant_a = await tenant_with_idp(admin_api, admin)
    tenant_b = await tenant_with_idp(admin_api, admin)
    app = await active_app(admin_api, admin)
    await grant(admin_api, admin, tenant_a, app["id"])
    other = await admin_api.client.get(access_url(tenant_b, app["id"]), headers=admin)
    assert other.status_code == 404
    assert (
        await admin_api.client.get(f"{TENANTS}/{tenant_b}/applications", headers=admin)
    ).json() == []


# ---------------------------------------------------------------- assignments


async def test_assignments(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await tenant_with_idp(admin_api, admin)
    other_tenant = await tenant_with_idp(admin_api, admin)
    app = await active_app(admin_api, admin)
    await grant(admin_api, admin, tenant_id, app["id"])
    member = (await add_member(admin_api, admin, tenant_id)).json()
    foreign = (await add_member(admin_api, admin, other_tenant)).json()
    url = f"{access_url(tenant_id, app['id'])}/assignments"

    created = await admin_api.client.put(f"{url}/{member['id']}", headers=admin)
    assert created.status_code == 201, created.text
    assert created.json()["status"] == "ACTIVE"
    same = await admin_api.client.put(f"{url}/{member['id']}", headers=admin)
    assert same.status_code == 200 and same.json()["version"] == created.json()["version"]
    events = superuser.execute(
        "SELECT count(*) FROM central_iam.audit_events WHERE resource_id = %s "
        "AND action = 'application_assignment.assign'",
        (created.json()["id"],),
    ).fetchone()
    assert events == (1,)  # the no-op repeat is not audited

    cross = await admin_api.client.put(f"{url}/{foreign['id']}", headers=admin)
    assert cross.status_code == 404  # another tenant's membership is invisible (RLS)

    listed = (await admin_api.client.get(url, headers=admin)).json()
    assert [a["membership_id"] for a in listed["items"]] == [member["id"]]

    removed = await admin_api.client.delete(f"{url}/{member['id']}", headers=admin)
    assert removed.status_code == 200 and removed.json()["assignment"]["status"] == "REVOKED"
    assert removed.json()["revoked_application_sessions"] == 0  # assignment not required
    assert (await admin_api.client.get(url, headers=admin)).json()["items"] == []
    history = (
        await admin_api.client.get(url, params={"active_only": "false"}, headers=admin)
    ).json()
    assert len(history["items"]) == 1
    gone = await admin_api.client.delete(f"{url}/{member['id']}", headers=admin)
    assert gone.status_code == 404
    readd = await admin_api.client.put(f"{url}/{member['id']}", headers=admin)
    assert readd.status_code == 200 and readd.json()["status"] == "ACTIVE"


async def test_assignment_needs_an_active_membership_and_access(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await tenant_with_idp(admin_api, admin)
    app = await active_app(admin_api, admin)
    member = (await add_member(admin_api, admin, tenant_id)).json()
    url = f"{access_url(tenant_id, app['id'])}/assignments/{member['id']}"
    no_access = await admin_api.client.put(url, headers=admin)
    assert no_access.status_code == 404
    await grant(admin_api, admin, tenant_id, app["id"])
    superuser.execute(
        "UPDATE central_iam.tenant_memberships SET status = 'SUSPENDED', suspended_at = now() WHERE id = %s",
        (member["id"],),
    )
    suspended = await admin_api.client.put(url, headers=admin)
    assert suspended.status_code == 409 and suspended.json()["code"] == "MEMBERSHIP_NOT_ACTIVE"
    await patch(admin_api, admin, tenant_id, app["id"], status="REVOKED", reason="done here")
    revoked = await admin_api.client.put(url, headers=admin)
    assert revoked.status_code == 409 and revoked.json()["code"] == "ACCESS_REVOKED"


async def test_requiring_assignment_ends_unassigned_members_sessions(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await tenant_with_idp(admin_api, admin)
    app = await active_app(admin_api, admin, backchannel_logout_uri="https://localhost:3443/bcl")
    await grant(admin_api, admin, tenant_id, app["id"])
    assigned = seed_app_session(superuser, tenant_id, app["id"])
    unassigned = seed_app_session(superuser, tenant_id, app["id"])
    url = f"{access_url(tenant_id, app['id'])}/assignments"
    assert (
        await admin_api.client.put(f"{url}/{assigned['membership']}", headers=admin)
    ).status_code == 201

    response = await patch(admin_api, admin, tenant_id, app["id"], assignment_required=True)
    assert response.status_code == 200, response.text
    assert response.json()["revoked_application_sessions"] == 1
    assert response.json()["queued_logout_notifications"] == 1
    assert session_status(superuser, unassigned["app_session"]) == ("REVOKED", "ACTIVE")
    assert session_status(superuser, assigned["app_session"]) == ("ACTIVE", "ACTIVE")

    removed = await admin_api.client.delete(f"{url}/{assigned['membership']}", headers=admin)
    assert removed.json()["revoked_application_sessions"] == 1
    assert session_status(superuser, assigned["app_session"]) == ("REVOKED", "ACTIVE")
    event = last_audit(
        superuser, removed.json()["assignment"]["id"], "application_assignment.revoke"
    )
    assert event is not None and event[5]["revoked_application_sessions"] == 1


async def test_ungranted_application_has_no_access_record(
    admin_api: AdminApi, admin: dict[str, str]
) -> None:
    # A WEB app with no grant has no access record in a tenant.
    tenant_id = await new_tenant(admin_api, admin)
    app = await create(admin_api, admin)
    assert (await add_jwk(admin_api, admin, app["id"])).status_code == 201
    assert (
        await admin_api.client.get(access_url(tenant_id, app["id"]), headers=admin)
    ).status_code == 404


# ---------------------------------------------------------------- review regressions


async def test_reactivation_applies_the_grant_rules(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await tenant_with_idp(admin_api, admin)
    app = await active_app(admin_api, admin)
    await grant(admin_api, admin, tenant_id, app["id"])
    await patch(admin_api, admin, tenant_id, app["id"], status="SUSPENDED", reason="pause")

    assert (await set_status(admin_api, admin, app["id"], "RETIRED")).status_code == 200
    retired = await patch(admin_api, admin, tenant_id, app["id"], status="ACTIVE", reason="resume")
    assert retired.status_code == 409 and retired.json()["code"] == "APPLICATION_RETIRED"

    other = await active_app(admin_api, admin)
    await grant(admin_api, admin, tenant_id, other["id"])
    await patch(admin_api, admin, tenant_id, other["id"], status="SUSPENDED", reason="pause")
    superuser.execute(
        "UPDATE central_iam.tenants SET status = 'SUSPENDED' WHERE id = %s", (tenant_id,)
    )
    tenant_down = await patch(
        admin_api, admin, tenant_id, other["id"], status="ACTIVE", reason="resume"
    )
    assert tenant_down.status_code == 409 and tenant_down.json()["code"] == "TENANT_NOT_AVAILABLE"


async def test_concurrent_first_grants_give_one_201_and_one_409(
    pooled_api: AdminApi, admin: dict[str, str]
) -> None:
    import asyncio  # noqa: PLC0415

    tenant_id = await tenant_with_idp(pooled_api, admin)
    app = await active_app(pooled_api, admin)
    responses = await asyncio.gather(
        *(grant(pooled_api, admin, tenant_id, app["id"]) for _ in range(3))
    )
    codes = sorted(r.status_code for r in responses)
    # Exactly one grant wins. A loser that raced the insert gets 409; one that started
    # after the winner committed sees the row and gets 428 (re-grant needs If-Match).
    # Never a 500.
    assert codes.count(201) == 1, [r.text for r in responses]
    assert set(codes) - {201} <= {409, 428}, [r.text for r in responses]


async def test_expired_membership_cannot_be_assigned(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await tenant_with_idp(admin_api, admin)
    app = await active_app(admin_api, admin)
    await grant(admin_api, admin, tenant_id, app["id"])
    member = (await add_member(admin_api, admin, tenant_id)).json()
    superuser.execute(
        "UPDATE central_iam.tenant_memberships SET joined_at = now() - interval '2 days', "
        "expires_at = now() - interval '1 minute' WHERE id = %s",
        (member["id"],),
    )
    response = await admin_api.client.put(
        f"{access_url(tenant_id, app['id'])}/assignments/{member['id']}", headers=admin
    )
    assert response.status_code == 409 and response.json()["code"] == "MEMBERSHIP_NOT_ACTIVE"
