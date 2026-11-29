"""Identity providers and memberships admin API (Sprint 1 step 4)."""

from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest

from tests.integration.conftest import AdminApi, AdminFactory, Platform
from tests.integration.test_admin_tenants import auth, seed_session
from tests.tokens import admin_claims, mint

pytestmark = pytest.mark.integration

TENANTS = "/iam/api/v1/admin/tenants"
CONSUMERS_TID = "9188040d-6c67-4c5b-b112-36a304b66dad"


@pytest.fixture
def admin(platform: Platform, make_admin: AdminFactory) -> dict[str, str]:
    """PLATFORM_ADMIN + SECURITY_ADMIN with fresh MFA, so every capability is available."""
    return auth(platform, make_admin("PLATFORM_ADMIN", "SECURITY_ADMIN"))


async def new_tenant(api: AdminApi, headers: dict[str, str]) -> str:
    response = await api.client.post(
        TENANTS, json={"tenant_key": f"f-{uuid4().hex[:12]}", "name": "Fed"}, headers=headers
    )
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


async def new_idp(
    api: AdminApi, headers: dict[str, str], tenant_id: str, **extra: Any
) -> dict[str, Any]:
    response = await api.client.post(
        f"{TENANTS}/{tenant_id}/identity-providers",
        json={"provider_name": "Entra", "entra_tenant_id": str(uuid4()), **extra},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return dict(response.json())


async def set_idp_status(
    api: AdminApi,
    headers: dict[str, str],
    tenant_id: str,
    idp: dict[str, Any],
    status: str,
    **extra: Any,
) -> Any:
    current = await api.client.get(
        f"{TENANTS}/{tenant_id}/identity-providers/{idp['id']}", headers=headers
    )
    return await api.client.post(
        f"{TENANTS}/{tenant_id}/identity-providers/{idp['id']}/status",
        json={"status": status, "reason": "test transition", **extra},
        headers={**headers, "If-Match": current.headers["etag"]},
    )


async def active_idp(api: AdminApi, headers: dict[str, str], tenant_id: str) -> dict[str, Any]:
    idp = await new_idp(api, headers, tenant_id)
    response = await set_idp_status(api, headers, tenant_id, idp, "ACTIVE")
    assert response.status_code == 200, response.text
    return dict(response.json()["identity_provider"])


async def add_member(api: AdminApi, headers: dict[str, str], tenant_id: str, **body: Any) -> Any:
    return await api.client.post(
        f"{TENANTS}/{tenant_id}/memberships", json={"oid": str(uuid4()), **body}, headers=headers
    )


# --- Identity providers


async def test_create_identity_provider(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    tid = str(uuid4())
    response = await admin_api.client.post(
        f"{TENANTS}/{tenant_id}/identity-providers",
        json={
            "provider_name": "Contoso Entra",
            "entra_tenant_id": tid,
            "assurance_context_map": {"c1": "MFA", "c2": "PHISHING_RESISTANT_MFA"},
            "allowed_claims": ["roles", "acct"],
        },
        headers=admin,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "PENDING"
    assert body["issuer"] == f"https://login.microsoftonline.com/{tid}/v2.0"
    assert body["authority_url"] == body["issuer"]
    assert body["assurance_context_map"] == {"c1": "MFA", "c2": "PHISHING_RESISTANT_MFA"}
    assert body["linked_identities"] == 0
    row = superuser.execute(
        "SELECT outcome FROM central_iam.audit_events WHERE resource_id = %s AND action = 'identity_provider.create'",
        (body["id"],),
    ).fetchone()
    assert row == ("SUCCESS",)


async def test_idp_writes_need_security_admin_and_fresh_auth(
    admin_api: AdminApi, platform: Platform, make_admin: AdminFactory, admin: dict[str, str]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    body = {"provider_name": "x", "entra_tenant_id": str(uuid4())}
    url = f"{TENANTS}/{tenant_id}/identity-providers"
    platform_admin = auth(platform, make_admin("PLATFORM_ADMIN"))
    assert (await admin_api.client.post(url, json=body, headers=platform_admin)).status_code == 403
    security_admin = make_admin("SECURITY_ADMIN")
    stale = auth(platform, security_admin, auth_age_seconds=1800)
    assert (await admin_api.client.post(url, json=body, headers=stale)).status_code == 401
    assert (
        await admin_api.client.post(url, json=body, headers=auth(platform, security_admin))
    ).status_code == 201
    auditor = auth(platform, make_admin("AUDITOR"))
    assert (await admin_api.client.get(url, headers=auditor)).status_code == 200


@pytest.mark.parametrize(
    "body",
    [
        {"provider_name": "x", "entra_tenant_id": CONSUMERS_TID},
        {"provider_name": "x", "entra_tenant_id": "not-a-guid"},
        {"provider_name": "x", "entra_tenant_id": "common"},
        {"provider_name": "x", "entra_tenant_id": str(uuid4()), "issuer": "https://evil/"},
        {
            "provider_name": "x",
            "entra_tenant_id": str(uuid4()),
            "assurance_context_map": {"c1": "SINGLE_FACTOR"},
        },
        {
            "provider_name": "x",
            "entra_tenant_id": str(uuid4()),
            "assurance_context_map": {"c 1": "MFA"},
        },
        {"provider_name": "x", "entra_tenant_id": str(uuid4()), "allowed_claims": ["bad claim"]},
    ],
)
async def test_idp_validation(
    admin_api: AdminApi, admin: dict[str, str], body: dict[str, Any]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    response = await admin_api.client.post(
        f"{TENANTS}/{tenant_id}/identity-providers", json=body, headers=admin
    )
    assert response.status_code == 422


async def test_one_directory_per_tenant(admin_api: AdminApi, admin: dict[str, str]) -> None:
    a, b = await new_tenant(admin_api, admin), await new_tenant(admin_api, admin)
    tid = str(uuid4())
    await new_idp(admin_api, admin, a, entra_tenant_id=tid)
    response = await admin_api.client.post(
        f"{TENANTS}/{b}/identity-providers",
        json={"provider_name": "dup", "entra_tenant_id": tid},
        headers=admin,
    )
    assert response.status_code == 409
    assert response.json()["code"] == "DIRECTORY_ALREADY_REGISTERED"


async def test_single_active_idp_and_atomic_replacement(
    admin_api: AdminApi, admin: dict[str, str]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    first = await active_idp(admin_api, admin, tenant_id)
    second = await new_idp(admin_api, admin, tenant_id)
    blocked = await set_idp_status(admin_api, admin, tenant_id, second, "ACTIVE")
    assert blocked.status_code == 409
    assert blocked.json()["code"] == "ANOTHER_IDENTITY_PROVIDER_ACTIVE"
    bad = await set_idp_status(admin_api, admin, tenant_id, second, "DISABLED", replace_active=True)
    assert bad.status_code == 422
    swapped = await set_idp_status(
        admin_api, admin, tenant_id, second, "ACTIVE", replace_active=True
    )
    assert swapped.status_code == 200, swapped.text
    listing = (
        await admin_api.client.get(f"{TENANTS}/{tenant_id}/identity-providers", headers=admin)
    ).json()
    assert {i["id"]: i["status"] for i in listing} == {
        first["id"]: "DISABLED",
        second["id"]: "ACTIVE",
    }


async def test_directory_change_only_while_unlinked(
    admin_api: AdminApi, admin: dict[str, str]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    idp = await active_idp(admin_api, admin, tenant_id)
    url = f"{TENANTS}/{tenant_id}/identity-providers/{idp['id']}"
    new_tid = str(uuid4())
    changed = await admin_api.client.patch(
        url, json={"entra_tenant_id": new_tid}, headers={**admin, "If-Match": f'"{idp["version"]}"'}
    )
    assert changed.status_code == 200, changed.text
    assert changed.json()["issuer"] == f"https://login.microsoftonline.com/{new_tid}/v2.0"
    assert (await add_member(admin_api, admin, tenant_id)).status_code == 201
    linked = await admin_api.client.patch(
        url,
        json={"entra_tenant_id": str(uuid4())},
        headers={**admin, "If-Match": changed.headers["etag"]},
    )
    assert linked.status_code == 409
    assert linked.json()["code"] == "IDENTITY_PROVIDER_HAS_LINKED_IDENTITIES"
    renamed = await admin_api.client.patch(
        url,
        json={"provider_name": "Renamed"},
        headers={**admin, "If-Match": changed.headers["etag"]},
    )
    assert renamed.status_code == 200
    assert renamed.json()["linked_identities"] == 1
    assert (
        await admin_api.client.patch(
            url, json={}, headers={**admin, "If-Match": renamed.headers["etag"]}
        )
    ).status_code == 422


async def test_disabling_idp_revokes_its_sessions(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    idp = await active_idp(admin_api, admin, tenant_id)
    ids = seed_session(superuser, tenant_id)
    response = await set_idp_status(admin_api, admin, tenant_id, idp, "DISABLED")
    assert response.status_code == 200, response.text
    assert response.json()["revoked_sso_sessions"] == 1
    assert response.json()["queued_logout_notifications"] == 1
    status = superuser.execute(
        "SELECT status FROM central_iam.sso_sessions WHERE id = %s", (ids["sso"],)
    ).fetchone()
    assert status == ("REVOKED",)


async def test_retired_idp_is_read_only(admin_api: AdminApi, admin: dict[str, str]) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    idp = await new_idp(admin_api, admin, tenant_id)
    retired = await set_idp_status(admin_api, admin, tenant_id, idp, "RETIRED")
    assert retired.status_code == 200
    url = f"{TENANTS}/{tenant_id}/identity-providers/{idp['id']}"
    etag = (await admin_api.client.get(url, headers=admin)).headers["etag"]
    assert (
        await admin_api.client.patch(
            url, json={"provider_name": "x"}, headers={**admin, "If-Match": etag}
        )
    ).status_code == 409
    back = await set_idp_status(admin_api, admin, tenant_id, idp, "ACTIVE")
    assert back.status_code == 409
    assert back.json()["code"] == "INVALID_IDENTITY_PROVIDER_TRANSITION"


async def test_platform_idp_cannot_be_left_inactive(
    admin_api: AdminApi, admin: dict[str, str], platform: Platform
) -> None:
    tenant_id = str(platform.tenant_id)
    current = (
        await active_idp(admin_api, admin, tenant_id)
        if not any(
            i["status"] == "ACTIVE"
            for i in (
                await admin_api.client.get(
                    f"{TENANTS}/{tenant_id}/identity-providers", headers=admin
                )
            ).json()
        )
        else next(
            i
            for i in (
                await admin_api.client.get(
                    f"{TENANTS}/{tenant_id}/identity-providers", headers=admin
                )
            ).json()
            if i["status"] == "ACTIVE"
        )
    )
    blocked = await set_idp_status(admin_api, admin, tenant_id, current, "DISABLED")
    assert blocked.status_code == 409
    assert blocked.json()["code"] == "PLATFORM_IDP_PROTECTED"
    # Switching directories stays possible: provision under the new IdP, then swap atomically.
    replacement = await new_idp(admin_api, admin, tenant_id)
    staged = await add_member(admin_api, admin, tenant_id, identity_provider_id=replacement["id"])
    assert staged.status_code == 201, staged.text
    assert staged.json()["identity_provider_id"] == replacement["id"]
    swapped = await set_idp_status(
        admin_api, admin, tenant_id, replacement, "ACTIVE", replace_active=True
    )
    assert swapped.status_code == 200, swapped.text


# --- Memberships


async def test_membership_needs_an_identity_provider(
    admin_api: AdminApi, admin: dict[str, str]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    response = await add_member(admin_api, admin, tenant_id)
    assert response.status_code == 409
    assert response.json()["code"] == "NO_IDENTITY_PROVIDER"


async def test_preprovision_member(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    idp = await active_idp(admin_api, admin, tenant_id)
    oid = str(uuid4())
    response = await add_member(
        admin_api, admin, tenant_id, oid=oid, display_name="Ada", email="ada@contoso.com"
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["oid"] == oid
    assert body["identity_provider_id"] == idp["id"]
    assert (body["status"], body["source"], body["membership_type"]) == (
        "ACTIVE",
        "PREPROVISIONED",
        "STANDARD",
    )
    assert body["principal_status"] == "ACTIVE"
    ident = superuser.execute(
        "SELECT issuer, subject, is_guest FROM central_iam.external_identities WHERE principal_id = %s",
        (body["principal_id"],),
    ).fetchone()
    assert ident == (idp["issuer"], oid, False)
    duplicate = await add_member(admin_api, admin, tenant_id, oid=oid)
    assert duplicate.status_code == 409
    assert duplicate.json()["code"] == "MEMBERSHIP_EXISTS"


@pytest.mark.parametrize(
    "body",
    [
        {"oid": "not-a-uuid"},
        {"oid": str(uuid4()), "membership_type": "SERVICE"},
        {"oid": str(uuid4()), "email": "not-an-email"},
        {"oid": str(uuid4()), "expires_at": "2020-01-01T00:00:00Z"},
        {"oid": str(uuid4()), "expires_at": "2099-01-01T00:00:00"},
        {"oid": str(uuid4()), "source": "JIT"},
    ],
)
async def test_membership_validation(
    admin_api: AdminApi, admin: dict[str, str], body: dict[str, Any]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    response = await admin_api.client.post(
        f"{TENANTS}/{tenant_id}/memberships", json=body, headers=admin
    )
    assert response.status_code == 422


async def test_guests_follow_tenant_policy(admin_api: AdminApi, admin: dict[str, str]) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    await active_idp(admin_api, admin, tenant_id)
    refused = await add_member(admin_api, admin, tenant_id, membership_type="GUEST")
    assert refused.status_code == 409
    assert refused.json()["code"] == "GUESTS_NOT_ALLOWED"
    policy = await admin_api.client.post(
        f"{TENANTS}/{tenant_id}/policies", json={"allow_guest_users": True}, headers=admin
    )
    await admin_api.client.post(
        f"{TENANTS}/{tenant_id}/policies/{policy.json()['policy_version']}/activate",
        headers={**admin, "If-Match": policy.headers["etag"]},
    )
    allowed = await add_member(admin_api, admin, tenant_id, membership_type="GUEST")
    assert allowed.status_code == 201, allowed.text
    assert allowed.json()["membership_type"] == "GUEST"


async def test_bulk_is_all_or_nothing(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    await active_idp(admin_api, admin, tenant_id)
    url = f"{TENANTS}/{tenant_id}/memberships/bulk"
    oids = [str(uuid4()) for _ in range(3)]
    ok = await admin_api.client.post(url, json={"items": [{"oid": o} for o in oids]}, headers=admin)
    assert ok.status_code == 201, ok.text
    assert ok.json()["created"] == 3
    fresh = [str(uuid4()) for _ in range(2)]
    conflict = await admin_api.client.post(
        url, json={"items": [{"oid": fresh[0]}, {"oid": oids[1]}, {"oid": fresh[1]}]}, headers=admin
    )
    assert conflict.status_code == 409
    assert oids[1] in conflict.json()["detail"]
    count = superuser.execute(
        "SELECT count(*) FROM central_iam.external_identities WHERE subject = ANY(%s)", (fresh,)
    ).fetchone()
    assert count == (0,)  # nothing from the failed batch was created
    dup = await admin_api.client.post(
        url, json={"items": [{"oid": fresh[0]}, {"oid": fresh[0]}]}, headers=admin
    )
    assert dup.status_code == 422
    too_many = await admin_api.client.post(
        url, json={"items": [{"oid": str(uuid4())} for _ in range(501)]}, headers=admin
    )
    assert too_many.status_code == 422


async def test_list_memberships(admin_api: AdminApi, admin: dict[str, str]) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    await active_idp(admin_api, admin, tenant_id)
    oids = [str(uuid4()) for _ in range(3)]
    await admin_api.client.post(
        f"{TENANTS}/{tenant_id}/memberships/bulk",
        json={"items": [{"oid": o} for o in oids]},
        headers=admin,
    )
    url = f"{TENANTS}/{tenant_id}/memberships"
    page1 = (await admin_api.client.get(url, params={"limit": 2}, headers=admin)).json()
    page2 = (
        await admin_api.client.get(
            url, params={"limit": 2, "cursor": page1["next_cursor"]}, headers=admin
        )
    ).json()
    assert len(page1["items"]) == 2 and len(page2["items"]) == 1 and page2["next_cursor"] is None
    found = (await admin_api.client.get(url, params={"oid": oids[2]}, headers=admin)).json()[
        "items"
    ]
    assert [m["oid"] for m in found] == [oids[2]]
    assert (await admin_api.client.get(url, params={"status": "SUSPENDED"}, headers=admin)).json()[
        "items"
    ] == []


async def test_update_membership(admin_api: AdminApi, admin: dict[str, str]) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    await active_idp(admin_api, admin, tenant_id)
    member = (await add_member(admin_api, admin, tenant_id)).json()
    url = f"{TENANTS}/{tenant_id}/memberships/{member['id']}"
    assert (
        await admin_api.client.patch(url, json={"display_name": "B"}, headers=admin)
    ).status_code == 428
    updated = await admin_api.client.patch(
        url,
        json={"expires_at": "2099-01-01T00:00:00Z", "display_name": "Bea"},
        headers={**admin, "If-Match": '"1"'},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["display_name"] == "Bea"
    assert updated.json()["expires_at"].startswith("2099-01-01")
    assert updated.headers["etag"] == '"2"'
    cleared = await admin_api.client.patch(
        url, json={"expires_at": None}, headers={**admin, "If-Match": '"2"'}
    )
    assert cleared.json()["expires_at"] is None
    assert (
        await admin_api.client.patch(
            url, json={"display_name": "C"}, headers={**admin, "If-Match": '"2"'}
        )
    ).status_code == 412


async def test_suspending_a_member_revokes_only_their_sessions(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    await active_idp(admin_api, admin, tenant_id)
    target, bystander = seed_session(superuser, tenant_id), seed_session(superuser, tenant_id)
    url = f"{TENANTS}/{tenant_id}/memberships/{target['membership']}/status"
    response = await admin_api.client.post(
        url,
        json={"status": "SUSPENDED", "reason": "investigation"},
        headers={**admin, "If-Match": '"1"'},
    )
    assert response.status_code == 200, response.text
    assert response.json()["membership"]["status"] == "SUSPENDED"
    assert response.json()["revoked_sso_sessions"] == 1
    states = superuser.execute(
        "SELECT id, status FROM central_iam.sso_sessions WHERE id = ANY(%s)",
        ([target["sso"], bystander["sso"]],),
    ).fetchall()
    assert dict(states) == {target["sso"]: "REVOKED", bystander["sso"]: "ACTIVE"}
    reactivated = await admin_api.client.post(
        url,
        json={"status": "ACTIVE", "reason": "cleared"},
        headers={**admin, "If-Match": response.headers["etag"]},
    )
    assert reactivated.status_code == 200
    revoked = await admin_api.client.post(
        url,
        json={"status": "REVOKED", "reason": "left company"},
        headers={**admin, "If-Match": reactivated.headers["etag"]},
    )
    assert revoked.status_code == 200
    terminal = await admin_api.client.post(
        url,
        json={"status": "ACTIVE", "reason": "undo"},
        headers={**admin, "If-Match": revoked.headers["etag"]},
    )
    assert terminal.status_code == 409
    expired = await admin_api.client.post(
        url,
        json={"status": "EXPIRED", "reason": "x"},
        headers={**admin, "If-Match": revoked.headers["etag"]},
    )
    assert expired.status_code == 422


async def test_admin_cannot_suspend_themselves_or_role_holders(
    admin_api: AdminApi,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    me = make_admin("PLATFORM_ADMIN", "SECURITY_ADMIN")
    headers = auth(platform, me)
    other = make_admin("AUDITOR")

    def membership_of(principal: UUID) -> tuple[Any, ...]:
        row = superuser.execute(
            "SELECT id, version FROM central_iam.tenant_memberships WHERE principal_id = %s",
            (principal,),
        ).fetchone()
        assert row is not None
        return tuple(row)

    for principal, code in ((me, "CANNOT_CHANGE_OWN_MEMBERSHIP"), (other, "ADMIN_ROLES_ASSIGNED")):
        membership_id, version = membership_of(principal)
        response = await admin_api.client.post(
            f"{TENANTS}/{platform.tenant_id}/memberships/{membership_id}/status",
            json={"status": "SUSPENDED", "reason": "test"},
            headers={**headers, "If-Match": f'"{version}"'},
        )
        assert response.status_code == 409
        assert response.json()["code"] == code


async def test_reactivation_requires_future_expiry(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    await active_idp(admin_api, admin, tenant_id)
    member = (await add_member(admin_api, admin, tenant_id)).json()
    superuser.execute(
        "UPDATE central_iam.tenant_memberships SET status = 'EXPIRED', expires_at = now() - interval '1 day', "
        "joined_at = now() - interval '2 days' WHERE id = %s",
        (member["id"],),
    )
    etag = (
        await admin_api.client.get(
            f"{TENANTS}/{tenant_id}/memberships/{member['id']}", headers=admin
        )
    ).headers["etag"]
    response = await admin_api.client.post(
        f"{TENANTS}/{tenant_id}/memberships/{member['id']}/status",
        json={"status": "ACTIVE", "reason": "renewed"},
        headers={**admin, "If-Match": etag},
    )
    assert response.status_code == 409
    assert response.json()["code"] == "MEMBERSHIP_EXPIRY_PASSED"


async def test_memberships_are_tenant_scoped(admin_api: AdminApi, admin: dict[str, str]) -> None:
    a, b = await new_tenant(admin_api, admin), await new_tenant(admin_api, admin)
    await active_idp(admin_api, admin, a)
    member = (await add_member(admin_api, admin, a)).json()
    assert (
        await admin_api.client.get(f"{TENANTS}/{b}/memberships/{member['id']}", headers=admin)
    ).status_code == 404
    assert (await admin_api.client.get(f"{TENANTS}/{b}/memberships", headers=admin)).json()[
        "items"
    ] == []


async def test_memberships_need_platform_admin_to_write(
    admin_api: AdminApi, platform: Platform, make_admin: AdminFactory, admin: dict[str, str]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    await active_idp(admin_api, admin, tenant_id)
    security_only = {
        "Authorization": f"Bearer {mint(platform.key, admin_claims(subject=make_admin('SECURITY_ADMIN'), tenant_id=platform.tenant_id))}"
    }
    assert (await add_member(admin_api, security_only, tenant_id)).status_code == 403
    assert (
        await admin_api.client.get(f"{TENANTS}/{tenant_id}/memberships", headers=security_only)
    ).status_code == 200


# --- Customer-owned Entra apps (ADR-036)

VAULT_REF = "vault:kv/central-iam/tenants/acme/entra"
RAW_SECRET = "Xq8Q~abcDEF.ghiJKL-mno_pqrSTUvwx12345"  # what an Entra secret looks like


def customer_app(**extra: Any) -> dict[str, Any]:
    return {
        "provider_name": "Acme-owned Entra app",
        "entra_tenant_id": str(uuid4()),
        "app_ownership": "CUSTOMER_APP",
        "entra_client_id": str(uuid4()),
        "client_auth_method": "CLIENT_SECRET",
        "client_secret_reference": VAULT_REF,
        **extra,
    }


async def test_create_customer_app_idp(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    body = customer_app()
    response = await admin_api.client.post(
        f"{TENANTS}/{tenant_id}/identity-providers", json=body, headers=admin
    )
    assert response.status_code == 201, response.text
    idp = response.json()
    assert idp["app_ownership"] == "CUSTOMER_APP"
    assert idp["entra_client_id"] == body["entra_client_id"]
    assert idp["client_secret_reference"] == VAULT_REF
    assert idp["credential_status"] == "UNKNOWN"  # nothing observed until the health check runs
    assert idp["credential_expires_at"] is None
    after = superuser.execute(
        "SELECT after_state FROM central_iam.audit_events WHERE resource_id = %s AND action = 'identity_provider.create'",
        (idp["id"],),
    ).fetchone()
    assert after is not None and after[0]["client_secret_reference"] == VAULT_REF


@pytest.mark.parametrize(
    ("override", "code"),
    [
        ({"entra_client_id": None}, None),
        ({"client_secret_reference": None}, None),
        ({"client_auth_method": "CERTIFICATE"}, None),  # certificate needs a thumbprint
        ({"app_ownership": "PLATFORM_APP"}, None),  # platform app takes no credentials
        ({"client_secret_reference": RAW_SECRET}, "INVALID_SECRET_REFERENCE"),
        ({"client_secret_reference": "vault:KV/Upper"}, "INVALID_SECRET_REFERENCE"),
        ({"client_secret_reference": "https://vault.example.com/x"}, "INVALID_SECRET_REFERENCE"),
    ],
)
async def test_customer_app_validation(
    admin_api: AdminApi, admin: dict[str, str], override: dict[str, Any], code: str | None
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    body = {k: v for k, v in customer_app(**override).items() if v is not None}
    response = await admin_api.client.post(
        f"{TENANTS}/{tenant_id}/identity-providers", json=body, headers=admin
    )
    assert response.status_code == 422
    if code:
        assert response.json()["code"] == code
    assert RAW_SECRET not in response.text  # a pasted secret is never echoed back


async def test_env_reference_allowed_locally(admin_api: AdminApi, admin: dict[str, str]) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    response = await admin_api.client.post(
        f"{TENANTS}/{tenant_id}/identity-providers",
        json=customer_app(client_secret_reference="env:ACME_ENTRA_CLIENT_SECRET"),
        headers=admin,
    )
    assert response.status_code == 201  # the test app runs with ENVIRONMENT=local


async def test_changing_the_reference_resets_observed_status(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    idp = (
        await admin_api.client.post(
            f"{TENANTS}/{tenant_id}/identity-providers", json=customer_app(), headers=admin
        )
    ).json()
    superuser.execute(
        "UPDATE central_iam.identity_providers SET credential_status = 'OK', "
        "credential_expires_at = now() + interval '200 days', credential_checked_at = now() WHERE id = %s",
        (idp["id"],),
    )
    url = f"{TENANTS}/{tenant_id}/identity-providers/{idp['id']}"
    etag = (await admin_api.client.get(url, headers=admin)).headers["etag"]
    moved = await admin_api.client.patch(
        url,
        json={"client_secret_reference": "vault:kv/central-iam/tenants/acme/entra-v2"},
        headers={**admin, "If-Match": etag},
    )
    assert moved.status_code == 200, moved.text
    body = moved.json()
    assert body["client_secret_reference"] == "vault:kv/central-iam/tenants/acme/entra-v2"
    assert body["credential_status"] == "UNKNOWN"
    assert body["credential_expires_at"] is None


async def test_platform_app_cannot_take_credentials(
    admin_api: AdminApi, admin: dict[str, str]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    idp = await new_idp(admin_api, admin, tenant_id)
    response = await admin_api.client.patch(
        f"{TENANTS}/{tenant_id}/identity-providers/{idp['id']}",
        json={"client_secret_reference": VAULT_REF},
        headers={**admin, "If-Match": '"1"'},
    )
    assert response.status_code == 422
    assert response.json()["code"] == "NOT_A_CUSTOMER_APP"


@pytest.mark.parametrize(
    ("observed", "allowed"),
    [("UNKNOWN", True), ("OK", True), ("INVALID", False), ("EXPIRED", False)],
)
async def test_activation_refuses_known_bad_credentials(
    admin_api: AdminApi,
    admin: dict[str, str],
    superuser: psycopg.Connection[Any],
    observed: str,
    allowed: bool,
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    idp = (
        await admin_api.client.post(
            f"{TENANTS}/{tenant_id}/identity-providers", json=customer_app(), headers=admin
        )
    ).json()
    superuser.execute(
        "UPDATE central_iam.identity_providers SET credential_status = %s WHERE id = %s",
        (observed, idp["id"]),
    )
    response = await set_idp_status(admin_api, admin, tenant_id, idp, "ACTIVE")
    if allowed:
        assert response.status_code == 200, response.text
    else:
        assert response.status_code == 409
        assert response.json()["code"] == "IDENTITY_PROVIDER_CREDENTIAL_UNUSABLE"


async def test_credential_attention_report(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id = await new_tenant(admin_api, admin)
    ids = {}
    for name, status, days in (
        ("unchecked", "UNKNOWN", None),
        ("soon", "OK", 10),
        ("healthy", "OK", 120),
        ("broken", "INVALID", 300),
    ):
        idp = (
            await admin_api.client.post(
                f"{TENANTS}/{tenant_id}/identity-providers",
                json=customer_app(provider_name=name),
                headers=admin,
            )
        ).json()
        superuser.execute(
            "UPDATE central_iam.identity_providers SET credential_status = %s, "
            "credential_expires_at = CASE WHEN %s::int IS NULL THEN NULL ELSE now() + make_interval(days => %s::int) END "
            "WHERE id = %s",
            (status, days, days, idp["id"]),
        )
        ids[name] = idp["id"]
    report = await admin_api.client.get(
        "/iam/api/v1/admin/identity-provider-credentials/attention",
        params={"within_days": 30},
        headers=admin,
    )
    assert report.status_code == 200, report.text
    flagged = {
        i["provider_name"] for i in report.json() if i["identity_provider_id"] in ids.values()
    }
    assert flagged == {"unchecked", "soon", "broken"}  # healthy (expires in 120 days) is not listed
    item = next(i for i in report.json() if i["identity_provider_id"] == ids["broken"])
    assert item["tenant_id"] == tenant_id
    assert item["credential_status"] == "INVALID"
