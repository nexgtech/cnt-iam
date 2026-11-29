"""Platform-admin assignments admin API (Sprint 1 step 9, ADR-029)."""

import asyncio
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest

from tests.integration.conftest import AdminApi, AdminFactory, Platform
from tests.integration.test_admin_tenants import auth, last_audit

pytestmark = pytest.mark.integration

ADMINS = "/iam/api/v1/admin/platform-admins"
ME = "/iam/api/v1/admin/me"


async def propose(
    api: AdminApi, headers: dict[str, str], principal: UUID, role: str, **extra: Any
) -> Any:
    return await api.client.post(
        ADMINS,
        json={
            "principal_id": str(principal),
            "admin_role": role,
            "reason": "new team member",
            **extra,
        },
        headers=headers,
    )


async def decide(api: AdminApi, headers: dict[str, str], assignment_id: str, action: str) -> Any:
    return await api.client.post(
        f"{ADMINS}/{assignment_id}/{action}", json={"reason": "reviewed"}, headers=headers
    )


async def test_propose_approve_and_revoke(
    admin_api: AdminApi,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    pa = auth(platform, make_admin("PLATFORM_ADMIN"))
    sa = auth(platform, make_admin("SECURITY_ADMIN"))
    make_admin("AUDITOR")  # so the candidate isn't the last auditor when revoked
    candidate = make_admin()  # platform member, no role yet
    candidate_headers = auth(platform, candidate)
    assert (await admin_api.client.get(ME, headers=candidate_headers)).status_code == 403

    proposed = await propose(admin_api, pa, candidate, "AUDITOR")
    assert proposed.status_code == 201, proposed.text
    assignment = proposed.json()
    assert assignment["status"] == "PENDING" and assignment["assignment_source"] == "ADMIN"
    assert (await admin_api.client.get(ME, headers=candidate_headers)).status_code == 403  # pending

    approved = await decide(admin_api, sa, assignment["id"], "approve")
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "ACTIVE" and approved.json()["approved_by"] is not None
    assert (await admin_api.client.get(ME, headers=candidate_headers)).status_code == 200
    event = last_audit(superuser, assignment["id"], "platform_admin.approve")
    assert event is not None and event[2] == platform.tenant_id and event[5]["reason"] == "reviewed"

    listed = (
        await admin_api.client.get(ADMINS, params={"principal_id": str(candidate)}, headers=sa)
    ).json()
    assert [a["id"] for a in listed] == [assignment["id"]]

    revoked = await decide(admin_api, sa, assignment["id"], "revoke")
    assert revoked.status_code == 200 and revoked.json()["status"] == "REVOKED"
    # Online check: the very next request is refused.
    assert (await admin_api.client.get(ME, headers=candidate_headers)).status_code == 403


async def test_separation_of_duties(
    admin_api: AdminApi, platform: Platform, make_admin: AdminFactory
) -> None:
    both_id = make_admin("PLATFORM_ADMIN", "SECURITY_ADMIN")
    both = auth(platform, both_id)
    candidate = make_admin()
    assert (await propose(admin_api, both, both_id, "AUDITOR")).json()["code"] == "SELF_ASSIGNMENT"

    proposal = (await propose(admin_api, both, candidate, "AUDITOR")).json()
    own = await decide(admin_api, both, proposal["id"], "approve")
    assert own.status_code == 409 and own.json()["code"] == "SELF_APPROVAL"

    # The recipient can't approve their own proposal either.
    security_admin = make_admin("SECURITY_ADMIN")
    for_sa = (await propose(admin_api, both, security_admin, "PLATFORM_ADMIN")).json()
    recipient = await decide(admin_api, auth(platform, security_admin), for_sa["id"], "approve")
    assert recipient.status_code == 409 and recipient.json()["code"] == "SELF_APPROVAL"


async def test_role_matrix_and_step_up(
    admin_api: AdminApi, platform: Platform, make_admin: AdminFactory
) -> None:
    candidate = make_admin()
    auditor = auth(platform, make_admin("AUDITOR"))
    pa_id = make_admin("PLATFORM_ADMIN")
    pa = auth(platform, pa_id)
    sa = auth(platform, make_admin("SECURITY_ADMIN"))
    assert (await admin_api.client.get(ADMINS, headers=auditor)).status_code == 200
    assert (await propose(admin_api, auditor, candidate, "AUDITOR")).status_code == 403
    assert (
        await propose(admin_api, sa, candidate, "AUDITOR")
    ).status_code == 403  # SA can't propose
    proposal = (await propose(admin_api, pa, candidate, "AUDITOR")).json()
    assert (
        await decide(admin_api, pa, proposal["id"], "approve")
    ).status_code == 403  # PA can't approve

    stale = auth(platform, pa_id, auth_age_seconds=3600)
    step_up = await propose(admin_api, stale, make_admin(), "AUDITOR")
    assert step_up.status_code == 401
    assert 'max_age="900"' in step_up.headers["www-authenticate"]


async def test_recipient_eligibility(
    admin_api: AdminApi, platform: Platform, make_admin: AdminFactory
) -> None:
    pa = auth(platform, make_admin("PLATFORM_ADMIN"))
    no_membership = make_admin(membership_status=None)
    response = await propose(admin_api, pa, no_membership, "AUDITOR")
    assert response.status_code == 409 and response.json()["code"] == "PLATFORM_MEMBERSHIP_REQUIRED"
    service_principal = make_admin(principal_type="SERVICE")
    response = await propose(admin_api, pa, service_principal, "AUDITOR")
    assert response.status_code == 409 and response.json()["code"] == "PRINCIPAL_NOT_ELIGIBLE"
    assert (await propose(admin_api, pa, uuid4(), "AUDITOR")).status_code == 404
    assert (await propose(admin_api, pa, make_admin(), "SUPER_ADMIN")).status_code == 422

    candidate = make_admin()
    assert (await propose(admin_api, pa, candidate, "AUDITOR")).status_code == 201
    duplicate = await propose(admin_api, pa, candidate, "AUDITOR")
    assert duplicate.status_code == 409 and duplicate.json()["code"] == "ADMIN_ROLE_EXISTS"


async def test_reject_and_expired_proposal(
    admin_api: AdminApi,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    pa = auth(platform, make_admin("PLATFORM_ADMIN"))
    sa = auth(platform, make_admin("SECURITY_ADMIN"))
    rejected = (await propose(admin_api, pa, make_admin(), "AUDITOR")).json()
    response = await decide(admin_api, sa, rejected["id"], "reject")
    assert response.status_code == 200 and response.json()["status"] == "REJECTED"
    again = await decide(admin_api, sa, rejected["id"], "approve")
    assert again.status_code == 409 and again.json()["code"] == "ADMIN_ASSIGNMENT_NOT_PENDING"

    stale = (await propose(admin_api, pa, make_admin(), "AUDITOR")).json()
    superuser.execute(
        "UPDATE central_iam.platform_admin_assignments SET granted_at = now() - interval '2 days', "
        "expires_at = now() - interval '1 day' WHERE id = %s",
        (stale["id"],),
    )
    expired = await decide(admin_api, sa, stale["id"], "approve")
    assert expired.status_code == 409 and expired.json()["code"] == "ADMIN_ASSIGNMENT_EXPIRED"
    assert (await decide(admin_api, sa, str(uuid4()), "approve")).status_code == 404


def keep_only(conn: psycopg.Connection[Any], role: str, keep: list[UUID]) -> None:
    """Make ``keep`` the only active holders of ``role`` (tests create admins freely)."""
    conn.execute(
        "UPDATE central_iam.platform_admin_assignments SET status = 'REVOKED', revoked_at = now() "
        "WHERE admin_role = %s AND status = 'ACTIVE' AND NOT (principal_id = ANY(%s))",
        (role, keep),
    )


async def test_last_holder_of_a_role_cannot_be_revoked(
    admin_api: AdminApi,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    only = make_admin("SECURITY_ADMIN")
    keep_only(superuser, "SECURITY_ADMIN", [only])
    mine = superuser.execute(
        "SELECT id FROM central_iam.platform_admin_assignments WHERE principal_id = %s", (only,)
    ).fetchone()
    assert mine is not None
    response = await decide(admin_api, auth(platform, only), str(mine[0]), "revoke")
    assert response.status_code == 409 and response.json()["code"] == "LAST_ADMIN_ROLE_HOLDER"


async def test_two_security_admins_revoking_each_other_leaves_one(
    pooled_api: AdminApi,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    first, second = make_admin("SECURITY_ADMIN"), make_admin("SECURITY_ADMIN")
    keep_only(superuser, "SECURITY_ADMIN", [first, second])
    ids = {
        principal: str(row[0])
        for principal in (first, second)
        if (
            row := superuser.execute(
                "SELECT id FROM central_iam.platform_admin_assignments WHERE principal_id = %s",
                (principal,),
            ).fetchone()
        )
    }
    responses = await asyncio.gather(
        decide(pooled_api, auth(platform, first), ids[second], "revoke"),
        decide(pooled_api, auth(platform, second), ids[first], "revoke"),
    )
    codes = sorted(r.status_code for r in responses)
    assert codes[0] == 200 and codes[1] in (403, 409), [r.text for r in responses]
    active = superuser.execute(
        "SELECT count(*) FROM central_iam.platform_admin_assignments "
        "WHERE admin_role = 'SECURITY_ADMIN' AND status = 'ACTIVE'"
    ).fetchone()
    assert active == (1,)
