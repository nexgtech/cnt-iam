"""/iam/callback/entra: code redemption, ID token, membership and assurance (Sprint 2 step 4)."""

import json
from collections.abc import AsyncIterator
from typing import Any
from uuid import uuid4

import httpx
import psycopg
import pytest

from app.protocol.transactions import TRANSACTION_COOKIE
from tests.integration.conftest import AdminFactory, PgInfo, Platform
from tests.integration.oidc_support import (
    AUTHORIZE,
    CALLBACK,
    ISSUER,
    SECRET_ENV,
    Env,
    World,
    oidc_env,
    params,
    query,
    txn_cookie,
    world,
)
from tests.integration.test_admin_federation import add_member
from tests.integration.test_admin_tenant_access import access_url, patch
from tests.integration.test_admin_tenants import auth

pytestmark = pytest.mark.integration

JIT = {"membership_mode": "JIT_APP_ROLE", "jit_required_app_role": "IAM.User"}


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
        environment.entra.expected_secret = "entra-secret-v1"
        yield environment


async def customer(env: Env, superuser: psycopg.Connection[Any], **kwargs: Any) -> World:
    return await world(env, superuser, customer_app=True, **kwargs)


async def member(env: Env, w: World, **body: Any) -> tuple[str, str]:
    """A pre-provisioned member: returns (oid, membership id)."""
    oid = str(uuid4())
    created = await add_member(env.api, env.admin, w.tenant_id, oid=oid, **body)
    assert created.status_code == 201, created.text
    return oid, created.json()["id"]


async def start(env: Env, w: World, **changes: Any) -> tuple[httpx.Response, str]:
    redirect = await env.api.client.get(
        AUTHORIZE, params=params(w, tenant_hint=w.tenant_key, **changes)
    )
    assert redirect.status_code == 302, redirect.text
    return redirect, txn_cookie(redirect)


async def callback(env: Env, cookie: str | None, **q: str) -> httpx.Response:
    client = env.api.client
    client.cookies.clear()
    if cookie is not None:
        client.cookies.set(TRANSACTION_COOKIE, cookie)
    response: httpx.Response = await client.get(CALLBACK, params=q)
    client.cookies.clear()
    return response


async def sign_in(env: Env, w: World, **claims: Any) -> httpx.Response:
    """The whole round trip: authorize → Entra → callback."""
    redirect, cookie = await start(env, w)
    code, state = env.entra.user_signs_in(redirect, **claims)
    return await callback(env, cookie, code=code, state=state)


def denied(response: httpx.Response) -> None:
    assert response.status_code == 302, response.text
    q = query(response)
    assert q["error"] == "access_denied"
    assert q["state"] == "client-state-123"
    assert q["iss"] == ISSUER


def last_login(superuser: psycopg.Connection[Any], w: World) -> dict[str, Any]:
    with superuser.cursor(row_factory=psycopg.rows.dict_row) as cur:
        row = cur.execute(
            "SELECT outcome, failure_code, principal_id, assurance_level, application_id "
            "FROM central_iam.auth_events WHERE tenant_id = %s AND event_type = 'LOGIN' "
            "ORDER BY occurred_at DESC LIMIT 1",
            (w.tenant_id,),
        ).fetchone()
    assert row is not None
    return row


# ---------------------------------------------------------------- success


async def test_preprovisioned_member_signs_in(env: Env, superuser: psycopg.Connection[Any]) -> None:
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    response = await sign_in(env, w, oid=oid, name="Ada Lovelace")
    assert response.status_code == 200, response.text
    assert "Ada Lovelace" in response.text
    assert "SINGLE_FACTOR" in response.text
    assert response.headers["cache-control"] == "no-store"
    cleared = next(
        h for h in response.headers.get_list("set-cookie") if h.startswith(TRANSACTION_COOKIE)
    )
    assert "max-age=0" in cleared.lower()
    event = last_login(superuser, w)
    assert event["outcome"] == "SUCCESS"
    assert event["assurance_level"] == "SINGLE_FACTOR"
    assert str(event["application_id"]) == w.app["id"]
    seen = superuser.execute(
        "SELECT last_authenticated_at IS NOT NULL FROM central_iam.external_identities "
        "WHERE subject = %s",
        (oid,),
    ).fetchone()
    assert seen == (True,)


async def test_the_transaction_is_single_use(env: Env, superuser: psycopg.Connection[Any]) -> None:
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    redirect, cookie = await start(env, w)
    code, state = env.entra.user_signs_in(redirect, oid=oid)
    assert (await callback(env, cookie, code=code, state=state)).status_code == 200
    replay = await callback(env, cookie, code=code, state=state)
    assert replay.status_code == 400
    assert "location" not in replay.headers
    assert env.entra.token_calls == 1


async def test_the_upstream_exchange_uses_pkce_and_the_secret(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    """FakeEntra checks S256(code_verifier) against the challenge sent at authorize."""
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    redirect, cookie = await start(env, w)
    code, state = env.entra.user_signs_in(redirect, oid=oid)
    # A code replayed into another browser's transaction is refused before Entra.
    _, other_cookie = await start(env, w)
    denied(await callback(env, other_cookie, code=code, state=state))
    assert env.entra.token_calls == 0
    assert (await callback(env, cookie, code=code, state=state)).status_code == 200
    assert env.entra.token_calls == 1


# ---------------------------------------------------------------- the browser leg


async def test_missing_or_unknown_cookie_shows_the_error_page(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    redirect, _ = await start(env, w)
    code, state = env.entra.user_signs_in(redirect, oid=str(uuid4()))
    for cookie in (None, "forged-cookie-value"):
        response = await callback(env, cookie, code=code, state=state)
        assert response.status_code == 400
        assert "location" not in response.headers
    assert env.entra.token_calls == 0


async def test_state_mismatch_is_refused_and_consumes_the_transaction(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    redirect, cookie = await start(env, w)
    code, state = env.entra.user_signs_in(redirect, oid=str(uuid4()))
    denied(await callback(env, cookie, code=code, state=state + "x"))
    assert (await callback(env, cookie, code=code, state=state)).status_code == 400
    assert env.entra.token_calls == 0


@pytest.mark.parametrize(
    ("upstream", "expected"),
    [
        ("access_denied", "access_denied"),
        ("interaction_required", "access_denied"),
        ("temporarily_unavailable", "server_error"),
        ("<script>", "server_error"),
    ],
)
async def test_entra_errors_are_mapped_not_echoed(
    env: Env, superuser: psycopg.Connection[Any], upstream: str, expected: str
) -> None:
    w = await customer(env, superuser)
    redirect, cookie = await start(env, w)
    _, state = env.entra.user_signs_in(redirect)
    response = await callback(
        env, cookie, error=upstream, error_description="<b>upstream detail</b>", state=state
    )
    assert response.status_code == 302
    q = query(response)
    assert q["error"] == expected
    assert "upstream detail" not in response.headers["location"]
    assert upstream not in q.get("error_description", "")


async def test_missing_code_is_refused(env: Env, superuser: psycopg.Connection[Any]) -> None:
    w = await customer(env, superuser)
    redirect, cookie = await start(env, w)
    _, state = env.entra.user_signs_in(redirect)
    denied(await callback(env, cookie, state=state))


# ---------------------------------------------------------------- code and ID token


async def test_a_rejected_code_is_refused(env: Env, superuser: psycopg.Connection[Any]) -> None:
    w = await customer(env, superuser)
    redirect, cookie = await start(env, w)
    _, state = env.entra.user_signs_in(redirect, oid=str(uuid4()))
    denied(await callback(env, cookie, code="not-a-code-entra-issued", state=state))


@pytest.mark.parametrize(
    "claims",
    [
        {"nonce": "another-transactions-nonce"},
        {"aud": "00000000-0000-0000-0000-000000000000"},
        {"iss": "https://login.microsoftonline.com/common/v2.0"},
        {"exp": 1_000_000_000},
        {"oid": None},
    ],
    ids=["nonce", "audience", "issuer", "expired", "no-oid"],
)
async def test_invalid_id_tokens_are_refused(
    env: Env, superuser: psycopg.Connection[Any], claims: dict[str, Any]
) -> None:
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    denied(await sign_in(env, w, **{"oid": oid, **claims}))


async def test_a_rotated_secret_is_re_read_once(
    env: Env, superuser: psycopg.Connection[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    assert (await sign_in(env, w, oid=oid)).status_code == 200  # v1 now cached
    monkeypatch.setenv(SECRET_ENV, "entra-secret-v2")
    env.entra.expected_secret = "entra-secret-v2"
    env.entra.token_calls = 0
    assert (await sign_in(env, w, oid=oid)).status_code == 200
    assert env.entra.token_calls == 2  # cached v1 refused, re-read v2 accepted


async def test_a_wrong_secret_is_not_retried_forever(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    env.entra.expected_secret = "something-else"
    denied(await sign_in(env, w, oid=oid))
    assert env.entra.token_calls == 2


async def test_entra_down_is_temporarily_unavailable(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    redirect, cookie = await start(env, w)
    code, state = env.entra.user_signs_in(redirect, oid=str(uuid4()))
    env.api.app.state.entra_directory._metadata.clear()
    env.entra.down = True
    response = await callback(env, cookie, code=code, state=state)
    assert response.status_code == 302
    assert query(response)["error"] == "temporarily_unavailable"


async def test_platform_app_idp_is_not_available_yet(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await world(env, superuser)
    redirect, cookie = await start(env, w)
    code, state = env.entra.user_signs_in(redirect, oid=str(uuid4()))
    response = await callback(env, cookie, code=code, state=state)
    assert query(response)["error"] == "temporarily_unavailable"
    assert env.entra.token_calls == 0


async def test_an_idp_disabled_mid_flight_is_refused(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    redirect, cookie = await start(env, w)
    code, state = env.entra.user_signs_in(redirect, oid=oid)
    superuser.execute(
        "UPDATE central_iam.identity_providers SET status = 'DISABLED' WHERE id = %s", (w.idp_id,)
    )
    denied(await callback(env, cookie, code=code, state=state))
    assert env.entra.token_calls == 0


# ---------------------------------------------------------------- membership (ADR-019/020)


async def test_unknown_user_is_denied_in_preprovisioned_mode(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    denied(await sign_in(env, w, oid=str(uuid4()), roles=["IAM.User"]))
    event = last_login(superuser, w)
    assert (event["outcome"], event["failure_code"]) == ("DENIED", "unknown_user")
    created = superuser.execute(
        "SELECT count(*) FROM central_iam.tenant_memberships WHERE tenant_id = %s", (w.tenant_id,)
    ).fetchone()
    assert created == (0,)


async def test_users_are_matched_by_oid_never_by_email(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    await member(env, w, email="ada@example.com")
    denied(await sign_in(env, w, oid=str(uuid4()), email="ada@example.com"))


async def test_a_member_of_another_tenant_is_unknown_here(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    a = await customer(env, superuser)
    b = await customer(env, superuser)
    oid, _ = await member(env, a)
    denied(await sign_in(env, b, oid=oid))
    assert last_login(superuser, b)["failure_code"] == "unknown_user"


async def test_jit_with_the_app_role_creates_a_membership(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser, policy=JIT)
    oid = str(uuid4())
    response = await sign_in(env, w, oid=oid, roles=["IAM.User"])
    assert response.status_code == 200, response.text
    row = superuser.execute(
        "SELECT m.id, m.source, m.status, m.membership_type FROM central_iam.tenant_memberships m "
        "JOIN central_iam.external_identities x ON x.principal_id = m.principal_id "
        "WHERE x.subject = %s AND m.tenant_id = %s",
        (oid, w.tenant_id),
    ).fetchone()
    assert row is not None
    assert row[1:] == ("JIT", "ACTIVE", "STANDARD")
    audit = superuser.execute(
        "SELECT actor_type, outcome FROM central_iam.audit_events "
        "WHERE action = 'membership.jit_create' AND resource_id = %s",
        (row[0],),
    ).fetchone()
    assert audit == ("USER", "SUCCESS")
    # The second sign-in reuses the membership.
    assert (await sign_in(env, w, oid=oid, roles=["IAM.User"])).status_code == 200
    count = superuser.execute(
        "SELECT count(*) FROM central_iam.tenant_memberships WHERE tenant_id = %s", (w.tenant_id,)
    ).fetchone()
    assert count == (1,)


async def test_jit_without_the_app_role_creates_nothing(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser, policy=JIT)
    denied(await sign_in(env, w, oid=str(uuid4()), roles=["Other.Role"]))
    assert last_login(superuser, w)["failure_code"] == "missing_app_role"
    count = superuser.execute(
        "SELECT count(*) FROM central_iam.principals p JOIN central_iam.external_identities x "
        "ON x.principal_id = p.id WHERE x.tenant_id = %s",
        (w.tenant_id,),
    ).fetchone()
    assert count == (0,)


async def test_jit_member_who_loses_the_role_is_suspended(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser, policy=JIT)
    oid = str(uuid4())
    assert (await sign_in(env, w, oid=oid, roles=["IAM.User"])).status_code == 200
    denied(await sign_in(env, w, oid=oid, roles=[]))
    status = superuser.execute(
        "SELECT m.status FROM central_iam.tenant_memberships m JOIN central_iam.external_identities x "
        "ON x.principal_id = m.principal_id WHERE x.subject = %s",
        (oid,),
    ).fetchone()
    assert status == ("SUSPENDED",)
    # Getting the role back does not silently reactivate the membership.
    denied(await sign_in(env, w, oid=oid, roles=["IAM.User"]))
    assert last_login(superuser, w)["failure_code"] == "membership_inactive"


@pytest.mark.parametrize("acct", [1, None], ids=["guest", "acct-missing"])
async def test_guests_are_denied_by_default(
    env: Env, superuser: psycopg.Connection[Any], acct: int | None
) -> None:
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    denied(await sign_in(env, w, oid=oid, acct=acct))
    assert last_login(superuser, w)["failure_code"] == "guest_not_allowed"


async def test_guests_sign_in_when_the_policy_allows(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser, policy={"allow_guest_users": True})
    oid, _ = await member(env, w, membership_type="GUEST")
    response = await sign_in(env, w, oid=oid, acct=1)
    assert response.status_code == 200, response.text


async def test_suspended_membership_is_denied(env: Env, superuser: psycopg.Connection[Any]) -> None:
    w = await customer(env, superuser)
    oid, membership_id = await member(env, w)
    superuser.execute(
        "UPDATE central_iam.tenant_memberships SET status = 'SUSPENDED', suspended_at = now() "
        "WHERE id = %s",
        (membership_id,),
    )
    denied(await sign_in(env, w, oid=oid))
    assert last_login(superuser, w)["failure_code"] == "membership_inactive"


async def test_disabled_principal_is_denied(env: Env, superuser: psycopg.Connection[Any]) -> None:
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    superuser.execute(
        "UPDATE central_iam.principals SET status = 'DISABLED' WHERE id = "
        "(SELECT principal_id FROM central_iam.external_identities WHERE subject = %s)",
        (oid,),
    )
    denied(await sign_in(env, w, oid=oid))
    assert last_login(superuser, w)["failure_code"] == "principal_inactive"


async def test_assignment_required_is_enforced(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser)
    oid, membership_id = await member(env, w)
    changed = await patch(env.api, env.admin, w.tenant_id, w.app["id"], assignment_required=True)
    assert changed.status_code == 200, changed.text
    denied(await sign_in(env, w, oid=oid))
    assert last_login(superuser, w)["failure_code"] == "not_assigned"
    assigned = await env.api.client.put(
        f"{access_url(w.tenant_id, w.app['id'])}/assignments/{membership_id}", headers=env.admin
    )
    assert assigned.status_code in (200, 201), assigned.text
    assert (await sign_in(env, w, oid=oid)).status_code == 200


# ---------------------------------------------------------------- assurance (ADR-022)


async def test_mfa_policy_without_a_mapped_context_refuses_before_entra(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(env, superuser, policy={"minimum_assurance": "MFA"})
    response = await env.api.client.get(AUTHORIZE, params=params(w, tenant_hint=w.tenant_key))
    assert response.status_code == 302
    assert query(response)["error"] == "access_denied"
    assert "login.microsoftonline.com" not in response.headers["location"]


async def test_mfa_is_requested_and_proven_by_the_mapped_context(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await customer(
        env,
        superuser,
        policy={"minimum_assurance": "MFA"},
        context_map={"c1": "MFA", "c2": "PHISHING_RESISTANT_MFA"},
    )
    oid, _ = await member(env, w)
    redirect, cookie = await start(env, w)
    claims = json.loads(query(redirect)["claims"])
    assert claims == {"id_token": {"acrs": {"essential": True, "value": "c1"}}}  # weakest enough
    code, state = env.entra.user_signs_in(redirect, oid=oid, acrs=["c1"])
    response = await callback(env, cookie, code=code, state=state)
    assert response.status_code == 200, response.text
    assert last_login(superuser, w)["assurance_level"] == "MFA"


@pytest.mark.parametrize(
    "claims", [{}, {"acrs": ["c9"]}, {"amr": ["mfa"]}], ids=["none", "unmapped", "amr"]
)
async def test_mfa_is_never_inferred(
    env: Env, superuser: psycopg.Connection[Any], claims: dict[str, Any]
) -> None:
    w = await customer(
        env, superuser, policy={"minimum_assurance": "MFA"}, context_map={"c1": "MFA"}
    )
    oid, _ = await member(env, w)
    denied(await sign_in(env, w, oid=oid, **claims))
    event = last_login(superuser, w)
    assert (event["failure_code"], event["assurance_level"]) == (
        "insufficient_assurance",
        "SINGLE_FACTOR",
    )


# ---------------------------------------------------------------- nothing sensitive leaks


async def test_codes_and_tokens_are_not_logged(
    env: Env, superuser: psycopg.Connection[Any], caplog: pytest.LogCaptureFixture
) -> None:
    w = await customer(env, superuser)
    oid, _ = await member(env, w)
    redirect, cookie = await start(env, w)
    code, state = env.entra.user_signs_in(redirect, oid=oid)
    with caplog.at_level("DEBUG"):
        response = await callback(env, cookie, code=code, state=state)
        assert response.status_code == 200
    # The test client's own request line (httpx, to the app) is not an app log.
    records = [r for r in caplog.records if not (r.name == "httpx" and CALLBACK in r.getMessage())]
    text = json.dumps([{**r.__dict__, "msg": r.getMessage()} for r in records], default=str)
    sso = next(
        h.split(";")[0].split("=", 1)[1]
        for h in response.headers.get_list("set-cookie")
        if h.startswith("__Host-iam_sso=")
    )
    for secret in (code, cookie, sso, "entra-secret-v1", "eyJ"):
        assert secret not in text
