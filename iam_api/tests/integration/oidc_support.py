"""Shared helpers for the browser sign-in tests (/iam/authorize, /iam/callback/entra).

``FakeEntra`` plays Microsoft Entra: tenant metadata, signing keys and a token
endpoint that checks the client secret and the PKCE verifier like Entra does.
"""

import hashlib
import json
import secrets
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

import httpx
import jwt
import psycopg

from app.domains.federation.entra import EntraDirectory
from app.domains.federation.models import entra_issuer
from app.domains.tenants.models import TenantPolicyConfig
from app.protocol.transactions import TRANSACTION_COOKIE, b64url
from tests.integration.conftest import AdminApi, PgInfo, custom_api
from tests.integration.test_admin_applications import active_app, create, set_status
from tests.integration.test_admin_federation import new_idp, new_tenant, set_idp_status
from tests.tokens import SigningKey

AUTHORIZE = "/iam/authorize"
CALLBACK = "/iam/callback/entra"
ISSUER = "http://localhost:8000/iam"
PLATFORM_ENTRA_APP = UUID("5b4e7f8a-0c1d-4e2f-9a3b-6c7d8e9f0a1b")
REDIRECT = "https://localhost:3443/auth/callback"
CLIENT_VERIFIER = "client-verifier-for-tests-0123456789abcdef"
CHALLENGE = b64url(hashlib.sha256(CLIENT_VERIFIER.encode()).digest())
SECRET_ENV = "CIAM_TEST_ENTRA_SECRET"


@dataclass
class IssuedCode:
    tid: str
    nonce: str
    challenge: str
    claims: dict[str, Any]


@dataclass
class FakeEntra:
    """Tenant metadata, JWKS and a token endpoint for any directory."""

    key: SigningKey = field(
        default_factory=lambda: SigningKey.generate("entra-test-key", bits=2048)
    )
    down: bool = False
    expected_secret: str | None = None  # None: accept any client_secret
    reject_secret_once: bool = False
    codes: dict[str, IssuedCode] = field(default_factory=dict)
    token_calls: int = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(503)
        parts = request.url.path.split("/")
        tid = parts[1]
        if request.url.path.endswith("/.well-known/openid-configuration"):
            base = f"https://login.microsoftonline.com/{tid}"
            return httpx.Response(
                200,
                json={
                    "issuer": entra_issuer(UUID(tid)),
                    "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
                    "token_endpoint": f"{base}/oauth2/v2.0/token",
                    "jwks_uri": f"{base}/discovery/v2.0/keys",
                },
            )
        if request.url.path.endswith("/discovery/v2.0/keys"):
            return httpx.Response(200, json={"keys": [self.key.public_jwk()]})
        if request.url.path.endswith("/oauth2/v2.0/token"):
            return self._token(
                tid, {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            )
        return httpx.Response(404)

    def _token(self, tid: str, form: dict[str, str]) -> httpx.Response:
        self.token_calls += 1
        if self.reject_secret_once:
            self.reject_secret_once = False
            return httpx.Response(401, json={"error": "invalid_client"})
        if self.expected_secret is not None and form.get("client_secret") != self.expected_secret:
            return httpx.Response(401, json={"error": "invalid_client"})
        issued = self.codes.pop(form.get("code", ""), None)
        if issued is None or issued.tid != tid:
            return httpx.Response(400, json={"error": "invalid_grant"})
        verifier = form.get("code_verifier", "")
        if b64url(hashlib.sha256(verifier.encode()).digest()) != issued.challenge:
            return httpx.Response(400, json={"error": "invalid_grant"})  # PKCE mismatch
        now = int(time.time())
        claims = {
            "iss": entra_issuer(UUID(tid)),
            "aud": form["client_id"],
            "exp": now + 3600,
            "iat": now,
            "nbf": now,
            "tid": tid,
            "nonce": issued.nonce,
            "ver": "2.0",
            "sub": f"pairwise-{secrets.token_hex(4)}",
            "acct": 0,
            "name": "Test User",
            "email": "test.user@example.com",
            **issued.claims,
        }
        claims = {k: v for k, v in claims.items() if v is not None}
        token = jwt.PyJWS().encode(
            json.dumps(claims).encode(),
            self.key.private_key,
            algorithm="RS256",
            headers={"kid": self.key.kid},
        )
        return httpx.Response(
            200, json={"token_type": "Bearer", "id_token": token, "access_token": "unused"}
        )

    def user_signs_in(self, redirect: httpx.Response, **claims: Any) -> tuple[str, str]:
        """Simulate the user authenticating at Entra: returns (code, upstream state)."""
        location = urlsplit(redirect.headers["location"])
        q = {k: v[0] for k, v in parse_qs(location.query).items()}
        code = secrets.token_urlsafe(24)
        self.codes[code] = IssuedCode(
            location.path.split("/")[1], q["nonce"], q["code_challenge"], claims
        )
        return code, q["state"]


@dataclass
class Env:
    api: AdminApi
    entra: FakeEntra
    admin: dict[str, str]


@asynccontextmanager
async def oidc_env(
    pg: PgInfo, redis_url: str, admin: dict[str, str], **overrides: Any
) -> AsyncIterator[Env]:
    """The app with a fake Entra behind its directory and token calls."""
    overrides.setdefault("entra_platform_client_id", PLATFORM_ENTRA_APP)
    async with custom_api(pg, redis_url, **overrides) as api:
        entra = FakeEntra()
        http = httpx.AsyncClient(transport=httpx.MockTransport(entra.handler))
        api.app.state.entra_directory = EntraDirectory(http)
        from app.domains.federation.entra import EntraTokenValidator  # noqa: PLC0415

        api.app.state.entra_validator = EntraTokenValidator(api.app.state.entra_directory)
        api.app.state.outbound_http = http
        yield Env(api=api, entra=entra, admin=admin)


@dataclass
class World:
    tenant_id: str
    tenant_key: str
    domain: str
    app: dict[str, Any]
    entra_tid: str
    entra_client_id: str
    idp_id: str


async def world(
    env: Env,
    superuser: psycopg.Connection[Any],
    *,
    grant: bool = True,
    customer_app: bool = False,
    policy: dict[str, Any] | None = None,
    context_map: dict[str, str] | None = None,
    **app_body: Any,
) -> World:
    """An ACTIVE tenant (with an ACTIVE policy and IdP, a verified domain) and an app."""
    api, admin = env.api, env.admin
    tenant_id = await new_tenant(api, admin)
    entra_client_id = str(uuid4())
    extra: dict[str, Any] = {"assurance_context_map": context_map} if context_map else {}
    if customer_app:
        extra.update(
            app_ownership="CUSTOMER_APP",
            entra_client_id=entra_client_id,
            client_auth_method="CLIENT_SECRET",
            client_secret_reference=f"env:{SECRET_ENV}",
        )
    idp = await new_idp(api, admin, tenant_id, **extra)
    activated = await set_idp_status(api, admin, tenant_id, idp, "ACTIVE")
    assert activated.status_code == 200, activated.text
    config = TenantPolicyConfig.model_validate(
        {"minimum_assurance": "SINGLE_FACTOR", **(policy or {})}
    ).model_dump(mode="json")
    superuser.execute(
        "INSERT INTO central_iam.tenant_policies (tenant_id, policy_version, policy_config, status, "
        "effective_from) VALUES (%s, 1, %s, 'ACTIVE', now())",
        (tenant_id, json.dumps(config)),
    )
    key = superuser.execute(
        "SELECT tenant_key FROM central_iam.tenants WHERE id = %s", (tenant_id,)
    ).fetchone()
    assert key is not None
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
        assert (await set_status(api, admin, app["id"], "ACTIVE")).status_code == 200
    else:
        app = await active_app(api, admin, **app_body)
    if grant:
        granted = await api.client.put(
            f"/iam/api/v1/admin/tenants/{tenant_id}/applications/{app['id']}",
            json={},
            headers=admin,
        )
        assert granted.status_code == 201, granted.text
    client_id = entra_client_id if customer_app else str(PLATFORM_ENTRA_APP)
    return World(tenant_id, key[0], domain, app, idp["entra_tenant_id"], client_id, idp["id"])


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
