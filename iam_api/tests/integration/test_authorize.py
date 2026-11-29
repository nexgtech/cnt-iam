"""/iam/authorize: validation, home-realm discovery and the Entra redirect (Sprint 2 step 3)."""

import hashlib
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from redis import Redis

from app.domains.federation.entra import EntraDirectory
from app.domains.federation.models import entra_issuer
from app.protocol.transactions import TRANSACTION_COOKIE, b64url, upstream_pkce
from tests.integration.conftest import AdminApi, AdminFactory, PgInfo, Platform, custom_api
from tests.integration.test_admin_applications import active_app, create, set_status
from tests.integration.test_admin_federation import active_idp, new_tenant
from tests.integration.test_admin_tenants import auth

pytestmark = pytest.mark.integration

AUTHORIZE = "/iam/authorize"
ORG = "/iam/authorize/organization"
ISSUER = "http://localhost:8000/iam"
PLATFORM_ENTRA_APP = UUID("5b4e7f8a-0c1d-4e2f-9a3b-6c7d8e9f0a1b")
REDIRECT = "https://localhost:3443/auth/callback"
CHALLENGE = b64url(hashlib.sha256(b"client-verifier-for-tests-0123456789abcdef").digest())


class FakeEntra:
    """Serves tenant-specific metadata for any directory; can be switched off."""

    def __init__(self) -> None:
        self.down = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(503)
        tid = request.url.path.split("/")[1]
        return httpx.Response(
            200,
            json={
                "issuer": entra_issuer(UUID(tid)),
                "authorization_endpoint": f"https://login.microsoftonline.com/{tid}/oauth2/v2.0/authorize",
                "token_endpoint": f"https://login.microsoftonline.com/{tid}/oauth2/v2.0/token",
                "jwks_uri": f"https://login.microsoftonline.com/{tid}/discovery/v2.0/keys",
            },
        )


@dataclass
class Env:
    api: AdminApi
    entra: FakeEntra
    admin: dict[str, str]


@pytest.fixture
async def env(
    pg: PgInfo, redis_url: str, platform: Platform, make_admin: AdminFactory
) -> AsyncIterator[Env]:
    async with custom_api(pg, redis_url, entra_platform_client_id=PLATFORM_ENTRA_APP) as api:
        entra = FakeEntra()
        api.app.state.entra_directory = EntraDirectory(
            httpx.AsyncClient(transport=httpx.MockTransport(entra.handler))
        )
        yield Env(
            api=api,
            entra=entra,
            admin=auth(platform, make_admin("PLATFORM_ADMIN", "SECURITY_ADMIN")),
        )


@dataclass
class World:
    tenant_id: str
    tenant_key: str
    domain: str
    app: dict[str, Any]
    entra_tid: str


async def world(
    env: Env, superuser: psycopg.Connection[Any], *, grant: bool = True, **app_body: Any
) -> World:
    """An ACTIVE tenant with an ACTIVE platform-app IdP, a verified domain, and an app."""
    api, admin = env.api, env.admin
    tenant_id = await new_tenant(api, admin)
    idp = await active_idp(api, admin, tenant_id)
    key = superuser.execute(
        "SELECT tenant_key FROM central_iam.tenants WHERE id = %s", (tenant_id,)
    ).fetchone()
    domain = f"{uuid4().hex[:10]}.example.com"
    superuser.execute(
        "UPDATE central_iam.tenants SET status = 'ACTIVE' WHERE id = %s", (tenant_id,)
    )
    superuser.execute(
        "INSERT INTO central_iam.tenant_domains (tenant_id, domain, verification_status, verified_at) "
        "VALUES (%s, %s, 'VERIFIED', now())",
        (tenant_id, domain),
    )
    if app_body.get("application_type") == "NATIVE":  # public client: no credential
        app = await create(api, admin, **app_body)
        activated = await set_status(api, admin, app["id"], "ACTIVE")
        assert activated.status_code == 200, activated.text
    else:
        app = await active_app(api, admin, **app_body)
    if grant:
        granted = await api.client.put(
            f"/iam/api/v1/admin/tenants/{tenant_id}/applications/{app['id']}",
            json={},
            headers=admin,
        )
        assert granted.status_code == 201, granted.text
    assert key is not None
    return World(tenant_id, key[0], domain, app, idp["entra_tenant_id"])


def params(w: World, **changes: Any) -> dict[str, Any]:
    base = {
        "client_id": w.app["client_id"],
        "redirect_uri": REDIRECT,
        "response_type": "code",
        "scope": "openid profile",
        "state": "client-state-123",
        "nonce": "client-nonce-456",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
    }
    base.update(changes)
    return {k: v for k, v in base.items() if v is not None}


def query(response: httpx.Response) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(response.headers["location"]).query).items()}


def txn_cookie(response: httpx.Response) -> str:
    header = next(
        h for h in response.headers.get_list("set-cookie") if h.startswith(TRANSACTION_COOKIE)
    )
    attrs = [a.strip().lower() for a in header.split(";")]
    assert {"secure", "httponly", "samesite=lax", "path=/"} <= set(attrs)
    assert not any(a.startswith("domain=") for a in attrs)  # __Host- rules
    return header.split(";")[0].split("=", 1)[1]


# ---------------------------------------------------------------- before the redirect is trusted


@pytest.mark.parametrize(
    "change",
    [
        {"client_id": "no-such-client"},
        {"redirect_uri": "https://localhost:3443/other"},
        {"redirect_uri": "https://evil.example.com/cb"},
        {"redirect_uri": None},
        {"client_id": None},
    ],
)
async def test_bad_client_or_redirect_never_redirects(
    env: Env, superuser: psycopg.Connection[Any], change: dict[str, Any]
) -> None:
    w = await world(env, superuser)
    response = await env.api.client.get(AUTHORIZE, params=params(w, **change))
    assert response.status_code == 400 and "location" not in response.headers
    assert "can't sign you in" in response.text
    assert "evil.example.com" not in response.text


async def test_repeated_client_id_never_redirects(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await world(env, superuser)
    url = httpx.URL(AUTHORIZE, params=[*params(w).items(), ("client_id", "second")])
    response = await env.api.client.get(url)
    assert response.status_code == 400 and "location" not in response.headers


async def test_disabled_and_service_clients_never_redirect(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await world(env, superuser)
    superuser.execute(
        "UPDATE central_iam.applications SET status = 'DISABLED' WHERE id = %s", (w.app["id"],)
    )
    assert (await env.api.client.get(AUTHORIZE, params=params(w))).status_code == 400
    service = await env.api.client.post(
        "/iam/api/v1/admin/applications",
        json={
            "name": "Svc",
            "owner_reference": "t",
            "application_type": "SERVICE",
            "service_tenant_id": w.tenant_id,
        },
        headers=env.admin,
    )
    response = await env.api.client.get(
        AUTHORIZE, params={**params(w), "client_id": service.json()["client_id"]}
    )
    assert response.status_code == 400


# ---------------------------------------------------------------- errors returned to the client


@pytest.mark.parametrize(
    ("change", "error", "has_state"),
    [
        ({"state": None}, "invalid_request", False),
        ({"response_type": "token"}, "unsupported_response_type", True),
        ({"code_challenge": None}, "invalid_request", True),
        ({"code_challenge_method": "plain"}, "invalid_request", True),
        ({"code_challenge": "too-short"}, "invalid_request", True),
        ({"scope": "openid offline_access"}, "invalid_scope", True),
        ({"nonce": None}, "invalid_request", True),
        ({"scope": "openid orders.read"}, "invalid_target", True),
        ({"resource": "https://unknown-api.example.com"}, "invalid_target", True),
        ({"prompt": "consent"}, "invalid_request", True),
        ({"prompt": "none"}, "login_required", True),
        ({"max_age": "-5"}, "invalid_request", True),
        ({"response_mode": "fragment"}, "invalid_request", True),
    ],
)
async def test_request_errors_go_back_with_state_and_iss(
    env: Env,
    superuser: psycopg.Connection[Any],
    change: dict[str, Any],
    error: str,
    has_state: bool,
) -> None:
    w = await world(env, superuser)
    response = await env.api.client.get(
        AUTHORIZE, params=params(w, tenant_hint=w.tenant_key, **change)
    )
    assert response.status_code == 302, response.text
    assert response.headers["location"].startswith(REDIRECT + "?")
    q = query(response)
    assert q["error"] == error and q["iss"] == ISSUER
    assert (q.get("state") == "client-state-123") if has_state else ("state" not in q)


async def test_repeated_parameter_is_invalid_request(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await world(env, superuser)
    url = httpx.URL(AUTHORIZE, params=[*params(w).items(), ("scope", "openid email")])
    response = await env.api.client.get(url)
    assert query(response)["error"] == "invalid_request"


async def test_api_scope_must_belong_to_the_resource(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await world(env, superuser)
    key = f"api-{uuid4().hex[:8]}"
    created = await env.api.client.post(
        "/iam/api/v1/admin/api-resources",
        json={
            "resource_key": key,
            "name": "Orders",
            "audience": f"https://{key}.example.com",
            "owner_reference": "t",
            "scopes": [{"scope_value": "orders.read"}],
        },
        headers=env.admin,
    )
    audience = created.json()["audience"]
    ok = await env.api.client.get(
        AUTHORIZE,
        params=params(w, tenant_hint=w.tenant_key, scope="openid orders.read", resource=audience),
    )
    assert urlsplit(ok.headers["location"]).hostname == "login.microsoftonline.com"
    foreign = await env.api.client.get(
        AUTHORIZE,
        params=params(w, tenant_hint=w.tenant_key, scope="openid orders.write", resource=audience),
    )
    assert query(foreign)["error"] == "invalid_scope"


# ---------------------------------------------------------------- the upstream redirect


async def test_tenant_hint_redirects_to_the_tenants_entra_directory(
    env: Env, superuser: psycopg.Connection[Any], redis_url: str
) -> None:
    w = await world(env, superuser)
    response = await env.api.client.get(
        AUTHORIZE, params=params(w, tenant_hint=w.tenant_key, login_hint="ada@x.com")
    )
    assert response.status_code == 302, response.text
    target = urlsplit(response.headers["location"])
    assert (target.hostname, target.path) == (
        "login.microsoftonline.com",
        f"/{w.entra_tid}/oauth2/v2.0/authorize",
    )
    q = query(response)
    assert q["client_id"] == str(PLATFORM_ENTRA_APP)
    assert q["redirect_uri"] == f"{ISSUER}/callback/entra"
    assert (q["response_type"], q["response_mode"], q["code_challenge_method"]) == (
        "code",
        "query",
        "S256",
    )
    assert q["login_hint"] == "ada@x.com"
    assert (
        q["state"] != "client-state-123" and q["nonce"] != "client-nonce-456"
    )  # fresh upstream values
    assert response.headers["cache-control"] == "no-store"

    cookie = txn_cookie(response)
    verifier, challenge = upstream_pkce(cookie)
    assert q["code_challenge"] == challenge
    redis = Redis.from_url(redis_url)
    key = "ciam:authz-txn:" + hashlib.sha256(cookie.encode()).hexdigest()
    stored = redis.get(key)
    assert stored is not None and 0 < redis.ttl(key) <= 600
    assert redis.get("ciam:authz-txn:" + cookie) is None  # keyed by digest, never the cookie
    record = json.loads(stored)
    assert record["tenant_id"] == w.tenant_id and record["upstream_state"] == q["state"]
    raw = stored.decode() if isinstance(stored, bytes) else str(stored)
    assert verifier not in raw and cookie not in raw  # nothing redeemable is stored


async def test_login_hint_domain_routes_only_when_verified(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await world(env, superuser)
    routed = await env.api.client.get(AUTHORIZE, params=params(w, login_hint=f"ada@{w.domain}"))
    assert urlsplit(routed.headers["location"]).hostname == "login.microsoftonline.com"
    superuser.execute(
        "UPDATE central_iam.tenant_domains SET verification_status = 'PENDING', verified_at = NULL WHERE domain = %s",
        (w.domain,),
    )
    unverified = await env.api.client.get(AUTHORIZE, params=params(w, login_hint=f"ada@{w.domain}"))
    assert unverified.status_code == 200 and "Sign in to your organization" in unverified.text


async def test_native_loopback_redirect_may_use_any_port(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await world(
        env,
        superuser,
        application_type="NATIVE",
        redirect_uris=["http://127.0.0.1/callback"],
        post_logout_redirect_uris=[],
    )
    response = await env.api.client.get(
        AUTHORIZE,
        params=params(w, tenant_hint=w.tenant_key, redirect_uri="http://127.0.0.1:53124/callback"),
    )
    assert response.status_code == 302
    assert urlsplit(response.headers["location"]).hostname == "login.microsoftonline.com"
    wrong_path = await env.api.client.get(
        AUTHORIZE, params=params(w, redirect_uri="http://127.0.0.1:53124/other")
    )
    assert wrong_path.status_code == 400


async def test_no_access_for_the_tenant_is_access_denied(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await world(env, superuser, grant=False)
    response = await env.api.client.get(AUTHORIZE, params=params(w, tenant_hint=w.tenant_key))
    assert query(response)["error"] == "access_denied"


async def test_inactive_tenant_hint_is_not_revealed(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await world(env, superuser)
    superuser.execute(
        "UPDATE central_iam.tenants SET status = 'SUSPENDED' WHERE id = %s", (w.tenant_id,)
    )
    response = await env.api.client.get(AUTHORIZE, params=params(w, tenant_hint=w.tenant_key))
    assert response.status_code == 200 and "Sign in to your organization" in response.text


async def test_entra_or_platform_app_unavailable(
    env: Env, superuser: psycopg.Connection[Any], pg: PgInfo, redis_url: str
) -> None:
    w = await world(env, superuser)
    env.entra.down = True
    down = await env.api.client.get(AUTHORIZE, params=params(w, tenant_hint=w.tenant_key))
    assert query(down)["error"] == "temporarily_unavailable"
    async with custom_api(pg, redis_url) as unconfigured:  # no ENTRA_PLATFORM_CLIENT_ID
        response = await unconfigured.client.get(
            AUTHORIZE, params=params(w, tenant_hint=w.tenant_key)
        )
    assert query(response)["error"] == "temporarily_unavailable"


# ---------------------------------------------------------------- organization selection


async def org_page(env: Env, w: World) -> tuple[str, str]:
    page = await env.api.client.get(AUTHORIZE, params=params(w))
    assert page.status_code == 200 and "Sign in to your organization" in page.text
    csrf = page.text.split("name='csrf' value='")[1].split("'")[0]
    return txn_cookie(page), csrf


async def post_org(
    env: Env, cookie: str | None, csrf: str, organization: str, **headers: str
) -> httpx.Response:
    hdrs = {"content-type": "application/x-www-form-urlencoded", **headers}
    if cookie:
        hdrs["cookie"] = f"{TRANSACTION_COOKIE}={cookie}"
    response: httpx.Response = await env.api.client.post(
        ORG, content=f"csrf={csrf}&organization={organization}", headers=hdrs
    )
    return response


async def test_organization_selection_by_email_or_key(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await world(env, superuser)
    cookie, csrf = await org_page(env, w)
    by_email = await post_org(env, cookie, csrf, f"ada%40{w.domain}")
    assert by_email.status_code == 302
    assert urlsplit(by_email.headers["location"]).path == f"/{w.entra_tid}/oauth2/v2.0/authorize"
    assert txn_cookie(by_email) == cookie  # same transaction continues

    cookie2, csrf2 = await org_page(env, w)
    by_key = await post_org(env, cookie2, csrf2, w.tenant_key)
    assert by_key.status_code == 302


async def test_organization_selection_refusals(
    env: Env, superuser: psycopg.Connection[Any]
) -> None:
    w = await world(env, superuser)
    cookie, csrf = await org_page(env, w)
    unknown = await post_org(env, cookie, csrf, "someone%40unknown-org.example")
    assert unknown.status_code == 200 and "couldn't find an organization" in unknown.text
    assert (await post_org(env, cookie, "wrong-csrf", w.tenant_key)).status_code == 400
    assert (await post_org(env, None, csrf, w.tenant_key)).status_code == 400
    cross_site = await post_org(env, cookie, csrf, w.tenant_key, origin="https://evil.example.com")
    assert cross_site.status_code == 400
