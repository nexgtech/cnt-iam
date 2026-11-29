"""SSO sessions: creation, reuse, prompt, max_age, step-up and rotation (Sprint 2 step 5)."""

import asyncio
import hashlib
import json
import time
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
import psycopg
import pytest

from app.protocol.sso import SSO_COOKIE
from app.protocol.transactions import TRANSACTION_COOKIE
from tests.integration.conftest import AdminFactory, PgInfo, Platform
from tests.integration.oidc_support import (
    AUTHORIZE,
    CALLBACK,
    SECRET_ENV,
    Env,
    World,
    oidc_env,
    params,
    query,
    txn_cookie,
)
from tests.integration.test_admin_applications import active_app
from tests.integration.test_admin_catalog_grants import approve, new_resource
from tests.integration.test_admin_tenant_access import patch
from tests.integration.test_admin_tenants import auth
from tests.integration.test_callback import customer, last_login, member

pytestmark = pytest.mark.integration


@pytest.fixture
async def env(
    pg: PgInfo,
    redis_url: str,
    platform: Platform,
    make_admin: AdminFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[Env]:
    monkeypatch.setenv(SECRET_ENV, "entra-secret-v1")
    admin = auth(platform, make_admin("PLATFORM_ADMIN", "SECURITY_ADMIN"))
    async with oidc_env(pg, redis_url, admin) as environment:
        yield environment


def _cookies(client: httpx.AsyncClient, **values: str | None) -> None:
    client.cookies.clear()
    for name, value in values.items():
        if value is not None:
            client.cookies.set(name, value)


async def authorize(
    env: Env, w: World, sso: str | None, *, hint: bool = True, **changes: Any
) -> httpx.Response:
    _cookies(env.api.client, **{SSO_COOKIE: sso})
    if hint:
        changes.setdefault("tenant_hint", w.tenant_key)
    response: httpx.Response = await env.api.client.get(AUTHORIZE, params=params(w, **changes))
    env.api.client.cookies.clear()
    return response


async def finish(
    env: Env, redirect: httpx.Response, sso: str | None, **claims: Any
) -> httpx.Response:
    """The user signs in at Entra; the browser returns to the callback."""
    assert urlsplit(redirect.headers["location"]).hostname == "login.microsoftonline.com"
    code, state = env.entra.user_signs_in(redirect, **claims)
    _cookies(env.api.client, **{TRANSACTION_COOKIE: txn_cookie(redirect), SSO_COOKIE: sso})
    response: httpx.Response = await env.api.client.get(
        CALLBACK, params={"code": code, "state": state}
    )
    env.api.client.cookies.clear()
    return response


async def login(
    env: Env,
    w: World,
    sso: str | None = None,
    *,
    authorize_changes: dict[str, Any] | None = None,
    **claims: Any,
) -> tuple[httpx.Response, str | None]:
    """Full upstream sign-in; returns the callback response and the SSO cookie it set."""
    response = await finish(
        env, await authorize(env, w, sso, **(authorize_changes or {})), sso, **claims
    )
    return response, sso_cookie(response)


def sso_cookie(response: httpx.Response) -> str | None:
    for header in response.headers.get_list("set-cookie"):
        if header.startswith(SSO_COOKIE + "="):
            return header.split(";")[0].split("=", 1)[1]
    return None


def session_row(superuser: psycopg.Connection[Any], cookie: str) -> dict[str, Any] | None:
    with superuser.cursor(row_factory=psycopg.rows.dict_row) as cur:
        return cur.execute(
            "SELECT id, sid, status, assurance_level, auth_time_source, principal_id, "
            "EXTRACT(EPOCH FROM idle_expires_at - now())::int AS idle_left, "
            "EXTRACT(EPOCH FROM absolute_expires_at - authenticated_at)::int AS absolute "
            "FROM central_iam.sso_sessions WHERE cookie_digest = %s",
            (hashlib.sha256(cookie.encode()).digest(),),
        ).fetchone()


def set_policy(superuser: psycopg.Connection[Any], w: World, **changes: Any) -> None:
    superuser.execute(
        "UPDATE central_iam.tenant_policies SET policy_config = policy_config || %s "
        "WHERE tenant_id = %s AND status = 'ACTIVE'",
        (json.dumps(changes), w.tenant_id),
    )


def reused(response: httpx.Response) -> bool:
    return response.status_code == 200 and "reused" in response.text


async def signed_in(
    env: Env, superuser: psycopg.Connection[Any], **kwargs: Any
) -> tuple[World, str, str]:
    """A tenant, a member and that member's SSO cookie."""
    w = await customer(env, superuser, **kwargs)
    oid, _ = await member(env, w)
    response, cookie = await login(env, w, oid=oid)
    assert response.status_code == 200, response.text
    assert cookie is not None
    return w, oid, cookie


# ---------------------------------------------------------------- creation


async def test_sign_in_creates_a_session_with_a_host_cookie(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(
        env,
        superuser,
        policy={
            "sso_idle_seconds": 1800,
            "sso_absolute_seconds": 3600,
            "refresh_idle_seconds": 1800,
        },
    )
    oid, _ = await member(env, w)
    response, cookie = await login(env, w, oid=oid)
    assert response.status_code == 200, response.text
    assert cookie is not None and len(cookie) >= 43
    header = next(h for h in response.headers.get_list("set-cookie") if h.startswith(SSO_COOKIE))
    attrs = {a.strip().lower() for a in header.split(";")[1:]}
    assert {"secure", "httponly", "samesite=lax", "path=/", "max-age=3600"} <= attrs
    assert not any(a.startswith("domain=") for a in attrs)
    row = session_row(superuser, cookie)
    assert row is not None
    assert (row["status"], row["assurance_level"], row["auth_time_source"]) == (
        "ACTIVE",
        "SINGLE_FACTOR",
        "TOKEN_ISSUED",
    )
    assert 1790 <= row["idle_left"] <= 1800
    assert row["absolute"] == 3600
    # Only the digest is stored: the raw value is nowhere in the table.
    leaked = superuser.execute(
        "SELECT count(*) FROM central_iam.sso_sessions s WHERE s::text LIKE %s", (f"%{cookie}%",)
    ).fetchone()
    assert leaked == (0,)
    assert "created" in response.text


async def test_denied_sign_in_creates_no_session(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    response, cookie = await login(env, w, oid=str(uuid4()))
    assert response.status_code == 302
    assert cookie is None
    count = superuser.execute(
        "SELECT count(*) FROM central_iam.sso_sessions WHERE tenant_id = %s", (w.tenant_id,)
    ).fetchone()
    assert count == (0,)


# ---------------------------------------------------------------- reuse


async def test_a_second_application_reuses_the_session_without_entra(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, _, cookie = await signed_in(env, superuser)
    other = await active_app(env.api, env.admin)
    granted = await env.api.client.put(
        f"/iam/api/v1/admin/tenants/{w.tenant_id}/applications/{other['id']}",
        json={},
        headers=env.admin,
    )
    assert granted.status_code == 201, granted.text
    calls = env.entra.token_calls
    w2 = World(w.tenant_id, w.tenant_key, w.domain, other, w.entra_tid, w.entra_client_id, w.idp_id)
    response = await authorize(env, w2, cookie)
    assert reused(response), response.text
    assert env.entra.token_calls == calls
    assert sso_cookie(response) is None  # reuse doesn't rotate
    event = last_login(superuser, w)  # LOGIN is unchanged
    assert event["outcome"] == "SUCCESS"
    reuse = superuser.execute(
        "SELECT outcome, application_id::text FROM central_iam.auth_events "
        "WHERE tenant_id = %s AND event_type = 'SSO_REUSE'",
        (w.tenant_id,),
    ).fetchall()
    assert reuse == [("SUCCESS", other["id"])]


async def test_the_cookie_routes_to_its_tenant_without_hints(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, _, cookie = await signed_in(env, superuser)
    assert reused(await authorize(env, w, cookie, hint=False))
    # Without a session the same request asks for the organization.
    page = await authorize(env, w, None, hint=False)
    assert page.status_code == 200
    assert "organization" in page.text.lower()


async def test_reuse_slides_the_idle_expiry(env: Env, superuser: psycopg.Connection[Any]) -> None:
    w, _, cookie = await signed_in(env, superuser)
    superuser.execute(
        "UPDATE central_iam.sso_sessions SET idle_expires_at = now() + interval '1 minute' "
        "WHERE cookie_digest = %s",
        (hashlib.sha256(cookie.encode()).digest(),),
    )
    assert reused(await authorize(env, w, cookie))
    row = session_row(superuser, cookie)
    assert row is not None and row["idle_left"] > 7000


@pytest.mark.parametrize(
    "change",
    [
        "status = 'REVOKED', revoked_at = now()",
        "idle_expires_at = now() - interval '1 second'",
        "authenticated_at = now() - interval '13 hours', absolute_expires_at = now() - interval '1 second', "
        "idle_expires_at = now() - interval '2 seconds'",
    ],
    ids=["revoked", "idle-expired", "absolute-expired"],
)
async def test_dead_sessions_are_not_reused(
    env: Env, superuser: psycopg.Connection[Any], change: str
) -> None:
    w, _, cookie = await signed_in(env, superuser)
    superuser.execute(
        f"UPDATE central_iam.sso_sessions SET {change} WHERE cookie_digest = %s",  # noqa: S608 - test literals
        (hashlib.sha256(cookie.encode()).digest(),),
    )
    upstream = await authorize(env, w, cookie)
    assert urlsplit(upstream.headers["location"]).hostname == "login.microsoftonline.com"
    silent = await authorize(env, w, cookie, prompt="none")
    assert query(silent)["error"] == "login_required"


async def test_forged_cookie_is_ignored(env: Env, superuser: psycopg.Connection[Any]) -> None:
    w, _, _ = await signed_in(env, superuser)
    response = await authorize(env, w, "forged-" + "A" * 40)
    assert urlsplit(response.headers["location"]).hostname == "login.microsoftonline.com"


async def test_a_session_never_crosses_tenants(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    a, _, cookie = await signed_in(env, superuser)
    b = await customer(env, superuser)
    other_tenant = await authorize(env, b, cookie)  # hint names tenant B
    assert urlsplit(other_tenant.headers["location"]).hostname == "login.microsoftonline.com"
    assert query(await authorize(env, b, cookie, prompt="none"))["error"] == "login_required"
    assert reused(await authorize(env, a, cookie))


@pytest.mark.parametrize(
    ("setup", "code"),
    [
        (
            "UPDATE central_iam.tenant_memberships SET status = 'SUSPENDED', suspended_at = now() "
            "WHERE principal_id = %(p)s",
            "membership_inactive",
        ),
        (
            "UPDATE central_iam.principals SET status = 'DISABLED' WHERE id = %(p)s",
            "principal_inactive",
        ),
    ],
    ids=["membership-suspended", "principal-disabled"],
)
async def test_lost_access_ends_reuse(
    env: Env, superuser: psycopg.Connection[Any], setup: str, code: str
) -> None:
    w, _, cookie = await signed_in(env, superuser)
    row = session_row(superuser, cookie)
    assert row is not None
    superuser.execute(setup, {"p": row["principal_id"]})
    assert query(await authorize(env, w, cookie, prompt="none"))["error"] == "access_denied"
    denied = superuser.execute(
        "SELECT outcome, failure_code FROM central_iam.auth_events "
        "WHERE tenant_id = %s AND event_type = 'SSO_REUSE'",
        (w.tenant_id,),
    ).fetchall()
    assert denied == [("DENIED", code)]
    # Interactive: back to Entra, where someone else may sign in.
    upstream = await authorize(env, w, cookie)
    assert urlsplit(upstream.headers["location"]).hostname == "login.microsoftonline.com"


async def test_assignment_required_is_checked_on_reuse(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, _, cookie = await signed_in(env, superuser)
    changed = await patch(env.api, env.admin, w.tenant_id, w.app["id"], assignment_required=True)
    assert changed.status_code == 200, changed.text
    assert query(await authorize(env, w, cookie, prompt="none"))["error"] == "access_denied"


async def test_guest_policy_is_checked_on_reuse(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser, policy={"allow_guest_users": True})
    oid, _ = await member(env, w, membership_type="GUEST")
    _, cookie = await login(env, w, oid=oid, acct=1)
    assert cookie is not None
    assert reused(await authorize(env, w, cookie))
    set_policy(superuser, w, allow_guest_users=False)
    assert query(await authorize(env, w, cookie, prompt="none"))["error"] == "access_denied"


async def test_an_application_without_tenant_access_is_refused(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, _, cookie = await signed_in(env, superuser)
    other = await active_app(env.api, env.admin)  # never granted to the tenant
    w2 = World(w.tenant_id, w.tenant_key, w.domain, other, w.entra_tid, w.entra_client_id, w.idp_id)
    assert query(await authorize(env, w2, cookie))["error"] == "access_denied"


# ---------------------------------------------------------------- prompt and max_age


async def test_prompt_none(env: Env, superuser: psycopg.Connection[Any]) -> None:
    w, _, cookie = await signed_in(env, superuser)
    assert reused(await authorize(env, w, cookie, prompt="none"))
    assert query(await authorize(env, w, None, prompt="none"))["error"] == "login_required"
    no_tenant = await authorize(env, w, None, hint=False, prompt="none")
    assert query(no_tenant)["error"] == "login_required"  # never the organization page


async def test_prompt_login_re_authenticates_and_rotates(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, oid, cookie = await signed_in(env, superuser)
    before = session_row(superuser, cookie)
    redirect = await authorize(env, w, cookie, prompt="login")
    assert query(redirect)["prompt"] == "login"
    response = await finish(env, redirect, cookie, oid=oid)
    assert response.status_code == 200, response.text
    assert "rotated" in response.text
    rotated = sso_cookie(response)
    assert rotated is not None and rotated != cookie
    after = session_row(superuser, rotated)
    assert before is not None and after is not None
    assert (after["id"], after["sid"]) == (before["id"], before["sid"])  # same session
    assert after["auth_time_source"] == "FORCED_REAUTH"
    assert session_row(superuser, cookie) is None  # the old value no longer exists
    assert not reused(await authorize(env, w, cookie))


async def test_max_age_needs_a_proven_auth_time(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, oid, cookie = await signed_in(env, superuser)  # auth_time = token iat: proves nothing
    redirect = await authorize(env, w, cookie, max_age="3600")
    assert query(redirect)["prompt"] == "login"
    assert (
        query(await authorize(env, w, cookie, max_age="3600", prompt="none"))["error"]
        == "login_required"
    )
    response = await finish(env, redirect, cookie, oid=oid)
    fresh = sso_cookie(response)
    assert fresh is not None
    assert reused(await authorize(env, w, fresh, max_age="3600"))
    # max_age=0 always re-authenticates.
    zero = await authorize(env, w, fresh, max_age="0")
    assert urlsplit(zero.headers["location"]).hostname == "login.microsoftonline.com"


async def test_max_age_is_enforced_against_auth_time(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, oid, cookie = await signed_in(env, superuser)
    _, fresh = await login(env, w, cookie, authorize_changes={"max_age": "600"}, oid=oid)
    assert fresh is not None
    superuser.execute(
        "UPDATE central_iam.sso_sessions SET auth_time = now() - interval '20 minutes' "
        "WHERE cookie_digest = %s",
        (hashlib.sha256(fresh.encode()).digest(),),
    )
    assert reused(await authorize(env, w, fresh, max_age="3600"))
    assert (
        query(await authorize(env, w, fresh, max_age="600", prompt="none"))["error"]
        == "login_required"
    )


async def test_upstream_auth_time_older_than_max_age_is_refused(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    response, cookie = await login(
        env, w, authorize_changes={"max_age": "300"}, oid=oid, auth_time=int(time.time()) - 3600
    )
    assert query(response)["error"] == "access_denied"
    assert cookie is None
    assert last_login(superuser, w)["failure_code"] == "stale_authentication"


async def test_upstream_auth_time_claim_is_used(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    _, cookie = await login(env, w, oid=oid, auth_time=int(time.time()) - 30)
    assert cookie is not None
    row = session_row(superuser, cookie)
    assert row is not None and row["auth_time_source"] == "UPSTREAM_CLAIM"
    assert reused(await authorize(env, w, cookie, max_age="300"))


# ---------------------------------------------------------------- step-up


async def test_step_up_when_the_policy_requires_more(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, oid, cookie = await signed_in(env, superuser, context_map={"c1": "MFA"})
    before = session_row(superuser, cookie)
    set_policy(superuser, w, minimum_assurance="MFA")
    assert query(await authorize(env, w, cookie, prompt="none"))["error"] == "interaction_required"
    redirect = await authorize(env, w, cookie)
    assert json.loads(query(redirect)["claims"]) == {
        "id_token": {"acrs": {"essential": True, "value": "c1"}}
    }
    response = await finish(env, redirect, cookie, oid=oid, acrs=["c1"])
    assert response.status_code == 200, response.text
    stepped = sso_cookie(response)
    assert stepped is not None and stepped != cookie
    after = session_row(superuser, stepped)
    assert before is not None and after is not None
    assert after["id"] == before["id"]
    assert after["assurance_level"] == "MFA"
    assert reused(await authorize(env, w, stepped, prompt="none"))


async def test_another_user_replaces_the_session(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, _, cookie = await signed_in(env, superuser)
    first = session_row(superuser, cookie)
    other_oid, _ = await member(env, w)
    response, second_cookie = await login(
        env, w, cookie, authorize_changes={"prompt": "login"}, oid=other_oid
    )
    assert response.status_code == 200, response.text
    assert second_cookie is not None
    second = session_row(superuser, second_cookie)
    old = superuser.execute(
        "SELECT status, revocation_reason FROM central_iam.sso_sessions WHERE id = %s",
        (first["id"] if first else None,),
    ).fetchone()
    assert second is not None and first is not None
    assert second["id"] != first["id"]
    assert old == ("REVOKED", "replaced_by_another_sign_in")


# ---------------------------------------------------------------- grants (SDD §3.2 checks 8-10)


async def granted_resource(env: Env, w: World, scopes: list[str]) -> dict[str, Any]:
    resource = await new_resource(env.api, env.admin)
    approved = await approve(env.api, env.admin, w.tenant_id, w.app["id"], resource["id"], scopes)
    assert approved.status_code == 201, approved.text
    return resource


def with_resource(resource: dict[str, Any], scope: str) -> dict[str, Any]:
    return {"resource": resource["audience"], "scope": f"openid {scope}"}


async def test_fresh_sign_in_needs_approved_grants(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    granted = await granted_resource(env, w, ["orders.read"])
    ungranted = await new_resource(env.api, env.admin)  # exists, never granted to this tenant
    ok = await authorize(env, w, None, **with_resource(granted, "orders.read"))
    assert urlsplit(ok.headers["location"]).hostname == "login.microsoftonline.com"
    for change in (with_resource(granted, "orders.write"), with_resource(ungranted, "orders.read")):
        assert query(await authorize(env, w, None, **change))["error"] == "access_denied"


@pytest.mark.parametrize("status", ["SUSPENDED", "REVOKED"])
async def test_reuse_rechecks_grants(
    env: Env, superuser: psycopg.Connection[Any], status: str
) -> None:
    w, _, cookie = await signed_in(env, superuser)
    resource = await granted_resource(env, w, ["orders.read"])
    request = with_resource(resource, "orders.read")
    assert reused(await authorize(env, w, cookie, **request))
    assert (
        query(await authorize(env, w, cookie, **with_resource(resource, "orders.admin")))["error"]
        == "access_denied"
    )
    superuser.execute(
        "UPDATE central_iam.application_resource_grants SET status = %s, "
        "revoked_at = CASE WHEN %s = 'REVOKED' THEN now() END WHERE resource_id = %s",
        (status, status, resource["id"]),
    )
    assert (
        query(await authorize(env, w, cookie, prompt="none", **request))["error"] == "access_denied"
    )


async def test_a_revoked_scope_grant_ends_reuse_for_that_scope(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, _, cookie = await signed_in(env, superuser)
    resource = await granted_resource(env, w, ["orders.read", "orders.write"])
    superuser.execute(
        "UPDATE central_iam.application_scope_grants sg SET status = 'REVOKED', revoked_at = now() "
        "FROM central_iam.oauth_scopes s WHERE s.id = sg.scope_id AND s.scope_value = 'orders.write' "
        "AND sg.resource_id = %s",
        (resource["id"],),
    )
    assert reused(await authorize(env, w, cookie, **with_resource(resource, "orders.read")))
    denied = await authorize(env, w, cookie, **with_resource(resource, "orders.write"))
    assert query(denied)["error"] == "access_denied"


# ---------------------------------------------------------------- audit and races


async def test_reuse_events_distinguish_denial_from_re_authentication(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, _, cookie = await signed_in(env, superuser)
    await authorize(env, w, cookie, max_age="60")  # TOKEN_ISSUED: must re-authenticate
    events = superuser.execute(
        "SELECT outcome, failure_code FROM central_iam.auth_events "
        "WHERE tenant_id = %s AND event_type = 'SSO_REUSE'",
        (w.tenant_id,),
    ).fetchall()
    assert events == [("FAILURE", "stale_authentication")]


async def test_a_session_without_its_identity_is_not_reused(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, _, cookie = await signed_in(env, superuser)
    row = session_row(superuser, cookie)
    assert row is not None
    # Simulate a broken link (not reachable through the API): remove the identity.
    superuser.execute("ALTER TABLE central_iam.external_identities DISABLE TRIGGER ALL")
    try:
        superuser.execute(
            "DELETE FROM central_iam.external_identities WHERE principal_id = %s",
            (row["principal_id"],),
        )
    finally:
        superuser.execute("ALTER TABLE central_iam.external_identities ENABLE TRIGGER ALL")
    assert query(await authorize(env, w, cookie, prompt="none"))["error"] == "access_denied"


async def test_concurrent_re_authentication_never_shares_a_cookie(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w, oid, cookie = await signed_in(env, superuser)
    redirects = [await authorize(env, w, cookie, prompt="login") for _ in range(2)]
    pending = []
    for redirect in redirects:
        code, state = env.entra.user_signs_in(redirect, oid=oid)
        pending.append((txn_cookie(redirect), code, state))

    async def complete(txn: str, code: str, state: str) -> httpx.Response:
        async with httpx.AsyncClient(
            transport=env.api.client._transport,
            base_url=env.api.client.base_url,
            cookies={TRANSACTION_COOKIE: txn, SSO_COOKIE: cookie},
        ) as client:
            return await client.get(CALLBACK, params={"code": code, "state": state})

    results = await asyncio.gather(*(complete(*p) for p in pending))
    assert all(r.status_code == 200 for r in results), [r.text for r in results]
    cookies = [sso_cookie(r) for r in results]
    assert None not in cookies and len(set(cookies)) == 2
    active = superuser.execute(
        "SELECT count(*) FROM central_iam.sso_sessions WHERE tenant_id = %s AND status = 'ACTIVE'",
        (w.tenant_id,),
    ).fetchone()
    assert active is not None and active[0] in (1, 2)  # rotated once; the loser gets a new one
    assert session_row(superuser, cookie) is None  # the presented value is gone
