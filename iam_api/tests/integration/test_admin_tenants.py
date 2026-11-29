"""Tenants, domains and policies admin API (Sprint 1 step 3)."""

from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest

from tests.integration.conftest import AdminApi, AdminFactory, Platform
from tests.tokens import admin_claims, mint

pytestmark = pytest.mark.integration

BASE = "/iam/api/v1/admin/tenants"


def auth(platform: Platform, principal: UUID, **claims: Any) -> dict[str, str]:
    token = mint(
        platform.key, admin_claims(subject=principal, tenant_id=platform.tenant_id, **claims)
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def pa(platform: Platform, make_admin: AdminFactory) -> dict[str, str]:
    """Headers for a PLATFORM_ADMIN with fresh MFA authentication."""
    return auth(platform, make_admin("PLATFORM_ADMIN"))


def key() -> str:
    return f"t-{uuid4().hex[:12]}"


async def create(
    api: AdminApi, headers: dict[str, str], tenant_key: str | None = None
) -> dict[str, Any]:
    response = await api.client.post(
        BASE, json={"tenant_key": tenant_key or key(), "name": "Acme"}, headers=headers
    )
    assert response.status_code == 201, response.text
    return dict(response.json())


def last_audit(
    conn: psycopg.Connection[Any], resource_id: UUID | str, action: str
) -> tuple[Any, ...] | None:
    return conn.execute(
        "SELECT outcome, actor_principal_id, tenant_id, before_state, after_state, event_metadata "
        "FROM central_iam.audit_events WHERE resource_id = %s AND action = %s "
        "ORDER BY occurred_at DESC LIMIT 1",
        (str(resource_id), action),
    ).fetchone()


def activate_prerequisites(conn: psycopg.Connection[Any], tenant_id: str) -> None:
    """IdP CRUD arrives in step 4; insert an active IdP and policy directly for now."""
    tid = uuid4()
    issuer = f"https://login.microsoftonline.com/{tid}/v2.0"
    with conn.transaction():
        conn.execute(
            "INSERT INTO central_iam.identity_providers "
            "(tenant_id, provider_name, entra_tenant_id, issuer, authority_url, status) "
            "VALUES (%s, 'Entra', %s, %s, %s, 'ACTIVE')",
            (tenant_id, tid, issuer, issuer),
        )
        conn.execute(
            "INSERT INTO central_iam.tenant_policies (tenant_id, policy_version, policy_config, status, effective_from) "
            "VALUES (%s, 1, %s, 'ACTIVE', now())",
            (
                tenant_id,
                psycopg.types.json.Jsonb(
                    {
                        "membership_mode": "PREPROVISIONED",
                        "allow_guest_users": False,
                        "minimum_assurance": "MFA",
                        "sso_idle_seconds": 7200,
                        "sso_absolute_seconds": 43200,
                        "refresh_idle_seconds": 7200,
                        "access_token_seconds": 300,
                        "upstream_logout": False,
                    }
                ),
            ),
        )


# --- Tenants


async def test_create_tenant(
    admin_api: AdminApi, pa: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant_key = key()
    response = await admin_api.client.post(
        BASE, json={"tenant_key": tenant_key, "name": " Acme Corp "}, headers=pa
    )
    assert response.status_code == 201
    body = response.json()
    assert body["tenant_key"] == tenant_key
    assert body["name"] == "Acme Corp"
    assert body["status"] == "PROVISIONING"
    assert body["is_platform_tenant"] is False
    assert response.headers["etag"] == '"1"'
    assert response.headers["location"].endswith(f"/tenants/{body['id']}")
    outcome, actor, tenant_id, _, after, _ = last_audit(superuser, body["id"], "tenant.create")  # type: ignore[misc]
    assert outcome == "SUCCESS"
    assert str(tenant_id) == body["id"]
    assert actor is not None
    assert after["tenant_key"] == tenant_key


async def test_duplicate_key_conflicts(admin_api: AdminApi, pa: dict[str, str]) -> None:
    tenant_key = key()
    await create(admin_api, pa, tenant_key)
    response = await admin_api.client.post(
        BASE, json={"tenant_key": tenant_key, "name": "x"}, headers=pa
    )
    assert response.status_code == 409
    assert response.json()["code"] == "TENANT_KEY_EXISTS"


@pytest.mark.parametrize(
    "body",
    [
        {"tenant_key": "platform", "name": "x"},
        {"tenant_key": "Upper", "name": "x"},
        {"tenant_key": "-bad", "name": "x"},
        {"tenant_key": "ok-key", "name": ""},
        {"tenant_key": "ok-key", "name": "x", "status": "ACTIVE"},
        {"tenant_key": "ok-key", "name": "x", "is_platform_tenant": True},
    ],
)
async def test_create_validation(
    admin_api: AdminApi, pa: dict[str, str], body: dict[str, Any]
) -> None:
    response = await admin_api.client.post(BASE, json=body, headers=pa)
    assert response.status_code == 422


async def test_auditor_cannot_create(
    admin_api: AdminApi, platform: Platform, make_admin: AdminFactory
) -> None:
    headers = auth(platform, make_admin("AUDITOR"))
    response = await admin_api.client.post(
        BASE, json={"tenant_key": key(), "name": "x"}, headers=headers
    )
    assert response.status_code == 403
    assert (await admin_api.client.get(BASE, headers=headers)).status_code == 200  # but may read


async def test_get_and_unknown(admin_api: AdminApi, pa: dict[str, str]) -> None:
    tenant = await create(admin_api, pa)
    response = await admin_api.client.get(f"{BASE}/{tenant['id']}", headers=pa)
    assert response.status_code == 200
    assert response.headers["etag"] == '"1"'
    missing = await admin_api.client.get(f"{BASE}/{uuid4()}", headers=pa)
    assert missing.status_code == 404
    assert missing.json()["code"] == "TENANT_NOT_FOUND"


async def test_list_pagination_and_filters(admin_api: AdminApi, pa: dict[str, str]) -> None:
    prefix = f"pg-{uuid4().hex[:6]}"
    keys = sorted(f"{prefix}-{i}" for i in range(3))
    for tenant_key in keys:
        await create(admin_api, pa, tenant_key)
    first = await admin_api.client.get(BASE, params={"key_prefix": prefix, "limit": 2}, headers=pa)
    assert first.status_code == 200
    page1 = first.json()
    assert [t["tenant_key"] for t in page1["items"]] == keys[:2]
    assert page1["next_cursor"]
    second = await admin_api.client.get(
        BASE, params={"key_prefix": prefix, "limit": 2, "cursor": page1["next_cursor"]}, headers=pa
    )
    page2 = second.json()
    assert [t["tenant_key"] for t in page2["items"]] == keys[2:]
    assert page2["next_cursor"] is None
    desc = await admin_api.client.get(
        BASE, params={"key_prefix": prefix, "order": "desc"}, headers=pa
    )
    assert [t["tenant_key"] for t in desc.json()["items"]] == keys[::-1]
    by_date = await admin_api.client.get(
        BASE, params={"key_prefix": prefix, "sort": "created_at", "limit": 1}, headers=pa
    )
    cursor = by_date.json()["next_cursor"]
    rest = await admin_api.client.get(
        BASE, params={"key_prefix": prefix, "sort": "created_at", "cursor": cursor}, headers=pa
    )
    assert len(rest.json()["items"]) == 2
    status = await admin_api.client.get(
        BASE, params={"key_prefix": prefix, "status": "ACTIVE"}, headers=pa
    )
    assert status.json()["items"] == []


@pytest.mark.parametrize(
    "params",
    [
        {"cursor": "not-base64!!"},
        {"cursor": "eyJ2IjogdHJ1ZSwgImlkIjogIngifQ"},
        {"sort": "id; DROP TABLE x"},
        {"limit": 1000},
        {"key_prefix": "a%' OR 1=1"},
    ],
)
async def test_list_rejects_bad_parameters(
    admin_api: AdminApi, pa: dict[str, str], params: dict[str, Any]
) -> None:
    response = await admin_api.client.get(BASE, params=params, headers=pa)
    assert response.status_code in {400, 422}


async def test_update_requires_if_match(
    admin_api: AdminApi, pa: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant = await create(admin_api, pa)
    url = f"{BASE}/{tenant['id']}"
    missing = await admin_api.client.patch(url, json={"name": "Renamed"}, headers=pa)
    assert missing.status_code == 428
    stale = await admin_api.client.patch(
        url, json={"name": "Renamed"}, headers={**pa, "If-Match": '"7"'}
    )
    assert stale.status_code == 412
    ok = await admin_api.client.patch(
        url, json={"name": "Renamed"}, headers={**pa, "If-Match": '"1"'}
    )
    assert ok.status_code == 200
    assert ok.json()["name"] == "Renamed"
    assert ok.headers["etag"] == '"2"'
    again = await admin_api.client.patch(
        url, json={"name": "Twice"}, headers={**pa, "If-Match": '"1"'}
    )
    assert again.status_code == 412
    _, _, _, before, after, _ = last_audit(superuser, tenant["id"], "tenant.update")  # type: ignore[misc]
    assert before["name"] == "Acme"
    assert after["name"] == "Renamed"
    immutable = await admin_api.client.patch(
        url, json={"tenant_key": "new"}, headers={**pa, "If-Match": '"2"'}
    )
    assert immutable.status_code == 422


# --- Tenant lifecycle


async def test_activation_requires_policy_and_idp(
    admin_api: AdminApi, pa: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant = await create(admin_api, pa)
    url = f"{BASE}/{tenant['id']}/status"
    body = {"status": "ACTIVE", "reason": "onboarding complete"}
    blocked = await admin_api.client.post(url, json=body, headers={**pa, "If-Match": '"1"'})
    assert blocked.status_code == 409
    assert blocked.json()["code"] == "TENANT_NOT_READY"
    assert "identity provider" in blocked.json()["detail"]
    assert last_audit(superuser, tenant["id"], "tenant.status_change")[0] == "FAILURE"  # type: ignore[index]

    activate_prerequisites(superuser, tenant["id"])
    ok = await admin_api.client.post(url, json=body, headers={**pa, "If-Match": '"1"'})
    assert ok.status_code == 200, ok.text
    assert ok.json()["tenant"]["status"] == "ACTIVE"
    assert last_audit(superuser, tenant["id"], "tenant.status_change")[0] == "SUCCESS"  # type: ignore[index]


async def test_invalid_transition(
    admin_api: AdminApi, platform: Platform, make_admin: AdminFactory
) -> None:
    headers = auth(platform, make_admin("PLATFORM_ADMIN"))
    tenant = await create(admin_api, headers)
    response = await admin_api.client.post(
        f"{BASE}/{tenant['id']}/status",
        json={"status": "RETIRED", "reason": "skip ahead"},
        headers={**headers, "If-Match": '"1"'},
    )
    assert response.status_code == 409
    assert response.json()["code"] == "INVALID_TENANT_TRANSITION"


async def test_platform_tenant_is_protected(
    admin_api: AdminApi, platform: Platform, pa: dict[str, str]
) -> None:
    current = await admin_api.client.get(f"{BASE}/{platform.tenant_id}", headers=pa)
    response = await admin_api.client.post(
        f"{BASE}/{platform.tenant_id}/status",
        json={"status": "SUSPENDED", "reason": "oops"},
        headers={**pa, "If-Match": current.headers["etag"]},
    )
    assert response.status_code == 409
    assert response.json()["code"] == "PLATFORM_TENANT_PROTECTED"


def seed_session(conn: psycopg.Connection[Any], tenant_id: str) -> dict[str, UUID]:
    """An active SSO session, application session, refresh family and token, with a
    back-channel-logout application, all in ``tenant_id``."""
    ids = {
        name: uuid4() for name in ("principal", "membership", "app", "sso", "app_session", "family")
    }
    idp = conn.execute(
        "SELECT id FROM central_iam.identity_providers WHERE tenant_id = %s AND status = 'ACTIVE'",
        (tenant_id,),
    ).fetchone()
    assert idp is not None
    with conn.transaction():
        conn.execute("INSERT INTO central_iam.principals (id) VALUES (%s)", (ids["principal"],))
        conn.execute(
            "INSERT INTO central_iam.tenant_memberships (id, tenant_id, principal_id, source) "
            "VALUES (%s, %s, %s, 'PREPROVISIONED')",
            (ids["membership"], tenant_id, ids["principal"]),
        )
        conn.execute(
            "INSERT INTO central_iam.applications (id, client_id, name, owner_reference, application_type, "
            "client_auth_method, grant_types, status, backchannel_logout_uri) VALUES "
            "(%s, %s, 'App', 'team', 'WEB', 'PRIVATE_KEY_JWT', ARRAY['authorization_code','refresh_token'], "
            "'ACTIVE', 'https://app.example.com/bcl')",
            (ids["app"], f"client-{ids['app'].hex[:12]}"),
        )
        conn.execute(
            "INSERT INTO central_iam.application_tenant_access (tenant_id, application_id, status, granted_at, approved_by) "
            "VALUES (%s, %s, 'ACTIVE', now(), %s)",
            (tenant_id, ids["app"], ids["principal"]),
        )
        conn.execute(
            "INSERT INTO central_iam.sso_sessions (id, tenant_id, principal_id, membership_id, identity_provider_id, "
            "sid, cookie_digest, authenticated_at, auth_time, assurance_level, idle_expires_at, absolute_expires_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, now(), now(), 'MFA', now() + interval '1 hour', now() + interval '8 hours')",
            (
                ids["sso"],
                tenant_id,
                ids["principal"],
                ids["membership"],
                idp[0],
                f"sid_{ids['sso'].hex}",
                ids["sso"].bytes + ids["sso"].bytes,
            ),
        )
        conn.execute(
            "INSERT INTO central_iam.application_sessions (id, tenant_id, sso_session_id, principal_id, membership_id, "
            "application_id, expires_at) VALUES (%s, %s, %s, %s, %s, %s, now() + interval '8 hours')",
            (
                ids["app_session"],
                tenant_id,
                ids["sso"],
                ids["principal"],
                ids["membership"],
                ids["app"],
            ),
        )
        conn.execute(
            "INSERT INTO central_iam.refresh_token_families (id, tenant_id, application_session_id, application_id, "
            "resource_set, absolute_expires_at) VALUES (%s, %s, %s, %s, ARRAY['https://api.example.com'], now() + interval '8 hours')",
            (ids["family"], tenant_id, ids["app_session"], ids["app"]),
        )
        conn.execute(
            "INSERT INTO central_iam.refresh_tokens (tenant_id, family_id, token_digest, digest_key_version, idle_expires_at) "
            "VALUES (%s, %s, %s, 1, now() + interval '1 hour')",
            (tenant_id, ids["family"], uuid4().bytes * 2),
        )
    return ids


async def test_suspend_is_high_impact_and_revokes_sessions(
    admin_api: AdminApi,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    fresh, stale = auth(platform, principal), auth(platform, principal, auth_age_seconds=1800)
    tenant = await create(admin_api, fresh)
    activate_prerequisites(superuser, tenant["id"])
    url = f"{BASE}/{tenant['id']}/status"
    await admin_api.client.post(
        url, json={"status": "ACTIVE", "reason": "go live"}, headers={**fresh, "If-Match": '"1"'}
    )
    ids = seed_session(superuser, tenant["id"])

    step_up = await admin_api.client.post(
        url,
        json={"status": "SUSPENDED", "reason": "contract paused"},
        headers={**stale, "If-Match": '"2"'},
    )
    assert step_up.status_code == 401
    assert 'max_age="900"' in step_up.headers["www-authenticate"]

    response = await admin_api.client.post(
        url,
        json={"status": "SUSPENDED", "reason": "contract paused"},
        headers={**fresh, "If-Match": '"2"'},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["tenant"]["status"] == "SUSPENDED"
    assert body["revoked_sso_sessions"] == 1
    assert body["revoked_refresh_token_families"] == 1
    assert body["queued_logout_notifications"] == 1

    states = superuser.execute(
        "SELECT (SELECT status FROM central_iam.sso_sessions WHERE id = %(sso)s), "
        "(SELECT status FROM central_iam.application_sessions WHERE id = %(app)s), "
        "(SELECT status FROM central_iam.refresh_token_families WHERE id = %(fam)s), "
        "(SELECT count(*) FROM central_iam.refresh_tokens WHERE family_id = %(fam)s AND status = 'ACTIVE'), "
        "(SELECT delivery_status FROM central_iam.logout_notifications WHERE sso_session_id = %(sso)s)",
        {"sso": ids["sso"], "app": ids["app_session"], "fam": ids["family"]},
    ).fetchone()
    assert states == ("REVOKED", "REVOKED", "REVOKED", 0, "PENDING")
    meta = last_audit(superuser, tenant["id"], "tenant.status_change")[5]  # type: ignore[index]
    assert meta["revoked_sso_sessions"] == 1
    assert meta["reason"] == "contract paused"


# --- Domains


async def test_domain_dns_verification(
    admin_api: AdminApi, pa: dict[str, str], superuser: psycopg.Connection[Any]
) -> None:
    tenant = await create(admin_api, pa)
    domain_name = f"{uuid4().hex[:8]}.example.com"
    created = await admin_api.client.post(
        f"{BASE}/{tenant['id']}/domains", json={"domain": domain_name.upper() + "."}, headers=pa
    )
    assert created.status_code == 201, created.text
    domain = created.json()
    assert domain["domain"] == domain_name
    assert domain["verification_status"] == "PENDING"
    assert domain["dns_record_name"] == f"_central-iam-challenge.{domain_name}"
    assert domain["dns_record_value"].startswith("central-iam-verification=")
    verify_url = f"{BASE}/{tenant['id']}/domains/{domain['id']}/verify"

    missing = await admin_api.client.post(verify_url, json={}, headers=pa)
    assert missing.status_code == 409
    assert missing.json()["code"] == "DOMAIN_VERIFICATION_FAILED"
    assert last_audit(superuser, domain["id"], "tenant_domain.verify")[0] == "FAILURE"  # type: ignore[index]

    admin_api.dns.fail = True
    assert (await admin_api.client.post(verify_url, json={}, headers=pa)).status_code == 503
    admin_api.dns.fail = False

    admin_api.dns.records[domain["dns_record_name"]] = ["unrelated", domain["dns_record_value"]]
    ok = await admin_api.client.post(verify_url, json={}, headers=pa)
    assert ok.status_code == 200, ok.text
    assert ok.json()["verification_status"] == "VERIFIED"
    resolved = superuser.execute(
        "SELECT tenant_id FROM central_iam.resolve_tenant_by_verified_domain(%s)", (domain_name,)
    ).fetchone()
    assert resolved is not None and str(resolved[0]) == tenant["id"]
    again = await admin_api.client.post(verify_url, json={}, headers=pa)
    assert again.status_code == 409

    disabled = await admin_api.client.post(
        f"{BASE}/{tenant['id']}/domains/{domain['id']}/disable",
        json={"reason": "domain sold"},
        headers={**pa, "If-Match": ok.headers["etag"]},
    )
    assert disabled.status_code == 200
    assert disabled.json()["verification_status"] == "DISABLED"
    assert (
        disabled.json()["dns_record_value"] != domain["dns_record_value"]
    )  # old TXT no longer counts
    still = await admin_api.client.post(verify_url, json={}, headers=pa)
    assert still.status_code == 409


async def test_domain_is_globally_unique(admin_api: AdminApi, pa: dict[str, str]) -> None:
    a, b = await create(admin_api, pa), await create(admin_api, pa)
    domain_name = f"{uuid4().hex[:8]}.example.org"
    assert (
        await admin_api.client.post(
            f"{BASE}/{a['id']}/domains", json={"domain": domain_name}, headers=pa
        )
    ).status_code == 201
    taken = await admin_api.client.post(
        f"{BASE}/{b['id']}/domains", json={"domain": domain_name}, headers=pa
    )
    assert taken.status_code == 409
    assert taken.json()["code"] == "DOMAIN_TAKEN"


@pytest.mark.parametrize(
    "domain",
    ["localhost", "1.2.3.4", "a..b.com", "-x.com", "x_y.com", "user@x.com", "x" * 250 + ".com"],
)
async def test_domain_validation(admin_api: AdminApi, pa: dict[str, str], domain: str) -> None:
    tenant = await create(admin_api, pa)
    response = await admin_api.client.post(
        f"{BASE}/{tenant['id']}/domains", json={"domain": domain}, headers=pa
    )
    assert response.status_code == 422


async def test_manual_verification_needs_justification_and_fresh_auth(
    admin_api: AdminApi,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    fresh, stale = auth(platform, principal), auth(platform, principal, auth_age_seconds=1800)
    tenant = await create(admin_api, fresh)
    domain = (
        await admin_api.client.post(
            f"{BASE}/{tenant['id']}/domains",
            json={"domain": f"{uuid4().hex[:8]}.example.net"},
            headers=fresh,
        )
    ).json()
    url = f"{BASE}/{tenant['id']}/domains/{domain['id']}/verify"
    assert (
        await admin_api.client.post(url, json={"method": "MANUAL"}, headers=fresh)
    ).status_code == 422
    body = {"method": "MANUAL", "justification": "verified out of band, ticket CHG-123"}
    assert (await admin_api.client.post(url, json=body, headers=stale)).status_code == 401
    ok = await admin_api.client.post(url, json=body, headers=fresh)
    assert ok.status_code == 200
    assert ok.json()["verification_method"] == "MANUAL"
    meta = last_audit(superuser, domain["id"], "tenant_domain.verify")[5]  # type: ignore[index]
    assert meta == {"method": "MANUAL", "justification": "verified out of band, ticket CHG-123"}


async def test_domains_are_tenant_scoped(admin_api: AdminApi, pa: dict[str, str]) -> None:
    a, b = await create(admin_api, pa), await create(admin_api, pa)
    domain = (
        await admin_api.client.post(
            f"{BASE}/{a['id']}/domains",
            json={"domain": f"{uuid4().hex[:8]}.example.com"},
            headers=pa,
        )
    ).json()
    # Tenant B's path cannot reach tenant A's domain: RLS hides it.
    assert (
        await admin_api.client.get(f"{BASE}/{b['id']}/domains/{domain['id']}", headers=pa)
    ).status_code == 404
    assert (await admin_api.client.get(f"{BASE}/{b['id']}/domains", headers=pa)).json() == []
    assert (await admin_api.client.get(f"{BASE}/{uuid4()}/domains", headers=pa)).status_code == 404


# --- Policies


VALID_POLICY = {"minimum_assurance": "MFA", "sso_idle_seconds": 3600, "sso_absolute_seconds": 28800}


async def test_policy_versions_and_activation(
    admin_api: AdminApi,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    fresh, stale = auth(platform, principal), auth(platform, principal, auth_age_seconds=1800)
    tenant = await create(admin_api, fresh)
    url = f"{BASE}/{tenant['id']}/policies"
    assert (await admin_api.client.get(f"{url}/active", headers=fresh)).status_code == 404

    v1 = await admin_api.client.post(url, json=VALID_POLICY, headers=fresh)
    assert v1.status_code == 201, v1.text
    assert v1.json()["policy_version"] == 1
    assert v1.json()["status"] == "DRAFT"
    assert v1.json()["config"]["membership_mode"] == "PREPROVISIONED"  # defaults applied

    activate = f"{url}/1/activate"
    assert (
        await admin_api.client.post(activate, headers={**stale, "If-Match": '"1"'})
    ).status_code == 401
    assert (await admin_api.client.post(activate, headers=fresh)).status_code == 428
    ok = await admin_api.client.post(activate, headers={**fresh, "If-Match": '"1"'})
    assert ok.status_code == 200
    assert ok.json()["status"] == "ACTIVE"
    assert ok.json()["effective_from"] is not None

    v2 = (
        await admin_api.client.post(
            url, json={**VALID_POLICY, "allow_guest_users": True}, headers=fresh
        )
    ).json()
    assert v2["policy_version"] == 2
    ok2 = await admin_api.client.post(f"{url}/2/activate", headers={**fresh, "If-Match": '"1"'})
    assert ok2.status_code == 200
    versions = (await admin_api.client.get(url, headers=fresh)).json()
    assert [(p["policy_version"], p["status"]) for p in versions] == [
        (2, "ACTIVE"),
        (1, "INACTIVE"),
    ]
    active = (await admin_api.client.get(f"{url}/active", headers=fresh)).json()
    assert active["config"]["allow_guest_users"] is True
    already = await admin_api.client.post(
        f"{url}/2/activate", headers={**fresh, "If-Match": ok2.headers["etag"]}
    )
    assert already.status_code == 409
    _, _, _, before, after, _ = last_audit(superuser, v2["id"], "tenant_policy.activate")  # type: ignore[misc]
    assert before["policy_version"] == 1
    assert after["status"] == "ACTIVE"


@pytest.mark.parametrize(
    "config",
    [
        {"sso_idle_seconds": 50000, "sso_absolute_seconds": 40000},
        {"sso_absolute_seconds": 999999},
        {"access_token_seconds": 3600},
        {"membership_mode": "JIT_APP_ROLE"},
        {"jit_required_app_role": "CentralIAM.User"},
        {"minimum_assurance": "NONE"},
        {"unknown_key": True},
    ],
)
async def test_policy_validation(
    admin_api: AdminApi, pa: dict[str, str], config: dict[str, Any]
) -> None:
    tenant = await create(admin_api, pa)
    response = await admin_api.client.post(
        f"{BASE}/{tenant['id']}/policies", json=config, headers=pa
    )
    assert response.status_code == 422


async def test_jit_policy_is_accepted_with_role(admin_api: AdminApi, pa: dict[str, str]) -> None:
    tenant = await create(admin_api, pa)
    response = await admin_api.client.post(
        f"{BASE}/{tenant['id']}/policies",
        json={"membership_mode": "JIT_APP_ROLE", "jit_required_app_role": "CentralIAM.User"},
        headers=pa,
    )
    assert response.status_code == 201
    assert response.json()["config"]["jit_required_app_role"] == "CentralIAM.User"


async def test_platform_policy_must_require_mfa(
    admin_api: AdminApi, platform: Platform, pa: dict[str, str]
) -> None:
    response = await admin_api.client.post(
        f"{BASE}/{platform.tenant_id}/policies",
        json={"minimum_assurance": "SINGLE_FACTOR"},
        headers=pa,
    )
    assert response.status_code == 422
    assert response.json()["code"] == "PLATFORM_POLICY_TOO_WEAK"
