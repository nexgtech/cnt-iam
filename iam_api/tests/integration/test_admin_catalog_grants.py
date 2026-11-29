"""API catalog and tenant grants admin API (Sprint 1 step 7)."""

import asyncio
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest

from tests.integration.conftest import AdminApi, AdminFactory, Platform
from tests.integration.test_admin_applications import active_app, create
from tests.integration.test_admin_federation import active_idp, new_tenant
from tests.integration.test_admin_tenants import auth, last_audit

pytestmark = pytest.mark.integration

RESOURCES = "/iam/api/v1/admin/api-resources"
TENANTS = "/iam/api/v1/admin/tenants"


@pytest.fixture
def admin(platform: Platform, make_admin: AdminFactory) -> dict[str, str]:
    return auth(platform, make_admin("PLATFORM_ADMIN", "SECURITY_ADMIN"))


def resource_body(**extra: Any) -> dict[str, Any]:
    key = f"api-{uuid4().hex[:10]}"
    return {
        "resource_key": key,
        "name": "Orders API",
        "audience": f"https://{key}.example.com",
        "owner_reference": "orders-team",
        "scopes": [
            {"scope_value": "orders.read", "description": "Read orders"},
            {"scope_value": "orders.write"},
            {"scope_value": "orders.admin"},
        ],
        **extra,
    }


async def new_resource(api: AdminApi, headers: dict[str, str], **extra: Any) -> dict[str, Any]:
    response = await api.client.post(RESOURCES, json=resource_body(**extra), headers=headers)
    assert response.status_code == 201, response.text
    return dict(response.json())


async def etag(api: AdminApi, headers: dict[str, str], url: str) -> str:
    response = await api.client.get(url, headers=headers)
    assert response.status_code == 200, response.text
    return str(response.headers["etag"])


async def setup(
    api: AdminApi,
    headers: dict[str, str],
    superuser: psycopg.Connection[Any],
    *,
    activate_tenant: bool = True,
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """A tenant with an ACTIVE IdP (and ACTIVE status), an ACTIVE app with ACTIVE access
    there, and a resource."""
    tenant_id = await new_tenant(api, headers)
    await active_idp(api, headers, tenant_id)
    if activate_tenant:  # tenant activation also needs a policy: set it directly here
        superuser.execute(
            "UPDATE central_iam.tenants SET status = 'ACTIVE' WHERE id = %s", (tenant_id,)
        )
    app = await active_app(api, headers)
    granted = await api.client.put(
        f"{TENANTS}/{tenant_id}/applications/{app['id']}", json={}, headers=headers
    )
    assert granted.status_code == 201, granted.text
    return tenant_id, app, await new_resource(api, headers)


async def approve(
    api: AdminApi,
    headers: dict[str, str],
    tenant_id: str,
    app_id: str,
    resource_id: str,
    scopes: list[str],
) -> Any:
    return await api.client.post(
        f"{TENANTS}/{tenant_id}/grants",
        json={"application_id": app_id, "resource_id": resource_id, "scopes": scopes},
        headers=headers,
    )


# ---------------------------------------------------------------- catalog


async def test_register_api_resource(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    body = resource_body()
    response = await admin_api.client.post(RESOURCES, json=body, headers=admin)
    assert response.status_code == 201, response.text
    created = response.json()
    assert created["status"] == "ACTIVE" and created["audience"] == body["audience"]
    assert sorted(s["scope_value"] for s in created["scopes"]) == [
        "orders.admin",
        "orders.read",
        "orders.write",
    ]
    assert response.headers["etag"] == '"1"'
    event = last_audit(superuser, created["id"], "api_resource.create")
    assert event is not None and event[0] == "SUCCESS"

    dup_key = await admin_api.client.post(
        RESOURCES, json={**resource_body(), "resource_key": body["resource_key"]}, headers=admin
    )
    assert dup_key.status_code == 409 and dup_key.json()["code"] == "RESOURCE_KEY_EXISTS"
    dup_aud = await admin_api.client.post(
        RESOURCES, json={**resource_body(), "audience": body["audience"]}, headers=admin
    )
    assert dup_aud.status_code == 409 and dup_aud.json()["code"] == "AUDIENCE_EXISTS"
    for bad in ({"audience": "HTTPS://x.example.com"}, {"scopes": [{"scope_value": "openid"}]}):
        rejected = await admin_api.client.post(
            RESOURCES, json={**resource_body(), **bad}, headers=admin
        )
        assert rejected.status_code == 422


async def test_catalog_roles(
    admin_api: AdminApi,
    admin: dict[str, str],
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    created = await new_resource(admin_api, admin)
    for role in ("AUDITOR", "SECURITY_ADMIN"):
        headers = auth(platform, make_admin(role))
        assert (
            await admin_api.client.get(f"{RESOURCES}/{created['id']}", headers=headers)
        ).status_code == 200
        assert (
            await admin_api.client.post(RESOURCES, json=resource_body(), headers=headers)
        ).status_code == 403


async def test_update_list_and_retire_resource(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    created = await new_resource(admin_api, admin)
    url = f"{RESOURCES}/{created['id']}"
    assert (await admin_api.client.patch(url, json={"name": "x"}, headers=admin)).status_code == 428
    renamed = await admin_api.client.patch(
        url, json={"name": "Orders v2"}, headers={**admin, "If-Match": '"1"'}
    )
    assert renamed.status_code == 200 and renamed.json()["name"] == "Orders v2"
    immutable = await admin_api.client.patch(
        url, json={"audience": "https://other.example.com"}, headers={**admin, "If-Match": '"2"'}
    )
    assert immutable.status_code == 422  # audience can't change

    confidential = await active_app(admin_api, admin)
    public = await create(
        admin_api,
        admin,
        application_type="NATIVE",
        redirect_uris=["http://127.0.0.1/cb"],
        post_logout_redirect_uris=[],
    )
    bad = await admin_api.client.patch(
        url, json={"introspection_client_id": public["id"]}, headers={**admin, "If-Match": '"2"'}
    )
    assert bad.status_code == 409 and bad.json()["code"] == "INTROSPECTION_CLIENT_INVALID"
    good = await admin_api.client.patch(
        url,
        json={"introspection_client_id": confidential["id"]},
        headers={**admin, "If-Match": '"2"'},
    )
    assert good.status_code == 200 and good.json()["introspection_client_id"] == confidential["id"]

    page = (await admin_api.client.get(RESOURCES, params={"limit": 1}, headers=admin)).json()
    assert len(page["items"]) == 1 and page["next_cursor"]

    retire = await admin_api.client.post(
        f"{url}/status",
        json={"status": "RETIRED", "reason": "replaced by v3"},
        headers={**admin, "If-Match": await etag(admin_api, admin, url)},
    )
    assert retire.status_code == 200 and retire.json()["status"] == "RETIRED"
    frozen = await admin_api.client.patch(
        url, json={"name": "y"}, headers={**admin, "If-Match": retire.headers["etag"]}
    )
    assert frozen.status_code == 409 and frozen.json()["code"] == "API_RESOURCE_RETIRED"
    revive = await admin_api.client.post(
        f"{url}/status",
        json={"status": "ACTIVE", "reason": "oops"},
        headers={**admin, "If-Match": retire.headers["etag"]},
    )
    assert revive.status_code == 409


async def test_scopes(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    created = await new_resource(admin_api, admin)
    url = f"{RESOURCES}/{created['id']}/scopes"
    added = await admin_api.client.post(url, json={"scope_value": "orders.export"}, headers=admin)
    assert added.status_code == 201
    dup = await admin_api.client.post(url, json={"scope_value": "orders.export"}, headers=admin)
    assert dup.status_code == 409 and dup.json()["code"] == "SCOPE_EXISTS"
    scope_id = added.json()["id"]
    disabled = await admin_api.client.patch(
        f"{url}/{scope_id}", json={"status": "DISABLED", "reason": "not ready"}, headers=admin
    )
    assert disabled.status_code == 200 and disabled.json()["status"] == "DISABLED"
    retired = await admin_api.client.patch(
        f"{url}/{scope_id}", json={"status": "RETIRED", "reason": "gone"}, headers=admin
    )
    assert retired.status_code == 200
    again = await admin_api.client.patch(
        f"{url}/{scope_id}", json={"description": "x"}, headers=admin
    )
    assert again.status_code == 409 and again.json()["code"] == "SCOPE_RETIRED"
    missing = await admin_api.client.patch(
        f"{url}/{uuid4()}", json={"description": "x"}, headers=admin
    )
    assert missing.status_code == 404


# ---------------------------------------------------------------- grants


async def test_approve_grant(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id, app, res = await setup(admin_api, admin, superuser)
    response = await approve(
        admin_api, admin, tenant_id, app["id"], res["id"], ["orders.read", "orders.write"]
    )
    assert response.status_code == 201, response.text
    grant = response.json()
    assert grant["status"] == "APPROVED" and grant["effective"] is True
    assert grant["not_effective_because"] == []
    assert grant["audience"] == res["audience"]
    assert sorted(s["scope_value"] for s in grant["scopes"]) == ["orders.read", "orders.write"]
    assert all(s["effective"] for s in grant["scopes"])
    event = last_audit(superuser, grant["id"], "grant.approve")
    assert event is not None and event[2] == UUID(tenant_id)
    assert event[4]["approved_scopes"] == ["orders.read", "orders.write"]

    dup = await approve(admin_api, admin, tenant_id, app["id"], res["id"], [])
    assert dup.status_code == 409 and dup.json()["code"] == "GRANT_EXISTS"
    listed = (
        await admin_api.client.get(
            f"{TENANTS}/{tenant_id}/grants", params={"application_id": app["id"]}, headers=admin
        )
    ).json()
    assert [g["id"] for g in listed] == [grant["id"]]


async def test_grant_preconditions(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id, app, res = await setup(admin_api, admin, superuser)
    no_access_app = await active_app(admin_api, admin)
    no_access = await approve(admin_api, admin, tenant_id, no_access_app["id"], res["id"], [])
    assert no_access.status_code == 409 and no_access.json()["code"] == "TENANT_ACCESS_NOT_ACTIVE"

    unknown = await approve(
        admin_api, admin, tenant_id, app["id"], res["id"], ["orders.read", "nope.secret-name"]
    )
    assert unknown.status_code == 422 and unknown.json()["code"] == "UNKNOWN_SCOPE"
    assert "nope.secret-name" not in unknown.text

    scope_id = next(s["id"] for s in res["scopes"] if s["scope_value"] == "orders.admin")
    await admin_api.client.patch(
        f"{RESOURCES}/{res['id']}/scopes/{scope_id}",
        json={"status": "DISABLED", "reason": "hold"},
        headers=admin,
    )
    disabled_scope = await approve(
        admin_api, admin, tenant_id, app["id"], res["id"], ["orders.admin"]
    )
    assert disabled_scope.status_code == 409 and disabled_scope.json()["code"] == "SCOPE_NOT_ACTIVE"

    other = await new_resource(admin_api, admin)
    url = f"{RESOURCES}/{other['id']}"
    await admin_api.client.post(
        f"{url}/status",
        json={"status": "DISABLED", "reason": "maintenance"},
        headers={**admin, "If-Match": await etag(admin_api, admin, url)},
    )
    disabled_resource = await approve(admin_api, admin, tenant_id, app["id"], other["id"], [])
    assert (
        disabled_resource.status_code == 409
        and disabled_resource.json()["code"] == "API_RESOURCE_NOT_ACTIVE"
    )
    assert (
        await approve(admin_api, admin, tenant_id, app["id"], str(uuid4()), [])
    ).status_code == 404


async def test_effective_state_explains_what_blocks_issuance(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id, app, res = await setup(admin_api, admin, superuser)
    grant = (
        await approve(
            admin_api, admin, tenant_id, app["id"], res["id"], ["orders.read", "orders.write"]
        )
    ).json()
    grant_url = f"{TENANTS}/{tenant_id}/grants/{grant['id']}"

    scope_id = next(s["id"] for s in res["scopes"] if s["scope_value"] == "orders.write")
    await admin_api.client.patch(
        f"{RESOURCES}/{res['id']}/scopes/{scope_id}",
        json={"status": "DISABLED", "reason": "hold"},
        headers=admin,
    )
    read = (await admin_api.client.get(grant_url, headers=admin)).json()
    assert read["effective"] is True
    assert {s["scope_value"]: s["effective"] for s in read["scopes"]} == {
        "orders.read": True,
        "orders.write": False,
    }

    access_url = f"{TENANTS}/{tenant_id}/applications/{app['id']}"
    await admin_api.client.patch(
        access_url,
        json={"status": "SUSPENDED", "reason": "incident"},
        headers={**admin, "If-Match": await etag(admin_api, admin, access_url)},
    )
    blocked = (await admin_api.client.get(grant_url, headers=admin)).json()
    assert blocked["effective"] is False
    assert blocked["not_effective_because"] == ["tenant access is SUSPENDED"]
    assert not any(s["effective"] for s in blocked["scopes"])


async def test_replace_scopes_and_lifecycle(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id, app, res = await setup(admin_api, admin, superuser)
    grant = (
        await approve(
            admin_api, admin, tenant_id, app["id"], res["id"], ["orders.read", "orders.write"]
        )
    ).json()
    url = f"{TENANTS}/{tenant_id}/grants/{grant['id']}"

    assert (
        await admin_api.client.put(f"{url}/scopes", json={"scopes": []}, headers=admin)
    ).status_code == 428
    replaced = await admin_api.client.put(
        f"{url}/scopes",
        json={"scopes": ["orders.read", "orders.admin"]},
        headers={**admin, "If-Match": await etag(admin_api, admin, url)},
    )
    assert replaced.status_code == 200, replaced.text
    approved = {s["scope_value"] for s in replaced.json()["scopes"] if s["status"] == "APPROVED"}
    assert approved == {"orders.read", "orders.admin"}
    event = last_audit(superuser, grant["id"], "grant.scopes_replace")
    assert (
        event is not None and event[5]["scopes_approved"] == 1 and event[5]["scopes_revoked"] == 1
    )

    suspended = await admin_api.client.post(
        f"{url}/status",
        json={"status": "SUSPENDED", "reason": "review"},
        headers={**admin, "If-Match": replaced.headers["etag"]},
    )
    assert suspended.status_code == 200 and suspended.json()["effective"] is False
    resumed = await admin_api.client.post(
        f"{url}/status",
        json={"status": "APPROVED", "reason": "reviewed"},
        headers={**admin, "If-Match": suspended.headers["etag"]},
    )
    assert resumed.status_code == 200 and resumed.json()["effective"] is True
    revoked = await admin_api.client.post(
        f"{url}/status",
        json={"status": "REVOKED", "reason": "contract ended"},
        headers={**admin, "If-Match": resumed.headers["etag"]},
    )
    body = revoked.json()
    assert body["status"] == "REVOKED" and all(s["status"] == "REVOKED" for s in body["scopes"])
    stuck = await admin_api.client.post(
        f"{url}/status",
        json={"status": "APPROVED", "reason": "again"},
        headers={**admin, "If-Match": revoked.headers["etag"]},
    )
    assert stuck.status_code == 409 and stuck.json()["code"] == "INVALID_GRANT_TRANSITION"

    again = await approve(admin_api, admin, tenant_id, app["id"], res["id"], ["orders.read"])
    assert again.status_code == 200 and again.json()["id"] == grant["id"]
    assert [s["scope_value"] for s in again.json()["scopes"] if s["status"] == "APPROVED"] == [
        "orders.read"
    ]


async def test_grants_are_tenant_isolated(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id, app, res = await setup(admin_api, admin, superuser)
    grant = (await approve(admin_api, admin, tenant_id, app["id"], res["id"], [])).json()
    other = await new_tenant(admin_api, admin)
    assert (
        await admin_api.client.get(f"{TENANTS}/{other}/grants/{grant['id']}", headers=admin)
    ).status_code == 404
    assert (await admin_api.client.get(f"{TENANTS}/{other}/grants", headers=admin)).json() == []


async def test_concurrent_approvals_never_500(
    pooled_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id, app, res = await setup(pooled_api, admin, superuser)
    responses = await asyncio.gather(
        *(
            approve(pooled_api, admin, tenant_id, app["id"], res["id"], ["orders.read"])
            for _ in range(3)
        )
    )
    codes = sorted(r.status_code for r in responses)
    assert codes.count(201) == 1 and set(codes) - {201} <= {409}, [r.text for r in responses]


async def test_grant_in_a_tenant_that_is_not_active_is_not_effective(
    admin_api: AdminApi, admin: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_id, app, res = await setup(admin_api, admin, superuser, activate_tenant=False)
    grant = (
        await approve(admin_api, admin, tenant_id, app["id"], res["id"], ["orders.read"])
    ).json()
    assert grant["effective"] is False
    assert grant["not_effective_because"] == ["tenant is PROVISIONING"]
    superuser.execute(
        "UPDATE central_iam.tenants SET status = 'ACTIVE' WHERE id = %s", (tenant_id,)
    )
    url = f"{TENANTS}/{tenant_id}/grants/{grant['id']}"
    assert (await admin_api.client.get(url, headers=admin)).json()["effective"] is True
