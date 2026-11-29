"""Authorization request validation and tenant routing for ``/iam/authorize`` (SDD §4.1-4.2).

Order matters (RFC 6749 §4.1.2.1): the client and redirect URI are validated
first, and any problem there shows an error page and never redirects. Only after
that are errors returned to the redirect URI.
"""

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import UUID

from app.core.database import Connection
from app.domains.grants.service import requested_grants_approved
from app.protocol.errors import AuthorizeError, ClientRequestError

OIDC_SCOPES = frozenset({"openid", "profile", "email"})
MAX_STATE = 512
MAX_NONCE = 512
MAX_LOGIN_HINT = 254
MAX_AGE_DIGITS = 9
MAX_CLIENT_ID = 255
MAX_REDIRECT_URI = 2048
MAX_RESOURCE_LENGTH = 512
_PKCE_CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{43}$")  # base64url(SHA-256), RFC 7636
_SCOPE_TOKEN = re.compile(r"^[\x21\x23-\x5b\x5d-\x7e]+$")  # RFC 6749 §3.3
_TENANT_KEY = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})
_SINGLE_VALUED = (
    "client_id",
    "redirect_uri",
    "response_type",
    "response_mode",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "prompt",
    "max_age",
    "login_hint",
    "tenant_hint",
)


@dataclass(frozen=True, slots=True)
class Client:
    """The validated client and its exact redirect URI for this request."""

    application_id: UUID
    client_id: str
    application_type: str
    redirect_uri: str


@dataclass(frozen=True, slots=True)
class AuthorizeRequest:
    """A fully validated authorization request."""

    client: Client
    state: str
    nonce: str | None
    code_challenge: str
    scopes: tuple[str, ...]
    resources: tuple[str, ...]
    prompt: str | None
    max_age: int | None
    login_hint: str | None
    tenant_hint: str | None


# ---------------------------------------------------------------- redirects


def error_redirect(
    redirect_uri: str, *, error: str, description: str, state: str | None, issuer: str
) -> str:
    """The redirect URI with an error response (RFC 6749 §4.1.2.1 + RFC 9207 ``iss``)."""
    params = {"error": error, "error_description": description, "iss": issuer}
    if state is not None:
        params["state"] = state
    return with_query(redirect_uri, params)


def with_query(uri: str, params: dict[str, str]) -> str:
    """Append ``params`` to ``uri``, keeping any query the registered URI already has."""
    parts = urlsplit(uri)
    query = [*parse_qsl(parts.query, keep_blank_values=True), *params.items()]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


# ---------------------------------------------------------------- client and redirect URI


def _single(query: list[tuple[str, str]], name: str) -> str | None:
    values = [v for k, v in query if k == name]
    return values[0] if values else None


def _loopback_match(registered: str, requested: str) -> bool:
    """RFC 8252 §7.3: for loopback IP redirects, any port matches."""
    reg, req = urlsplit(registered), urlsplit(requested)
    if reg.scheme != "http" or req.scheme != "http" or reg.hostname not in _LOOPBACK_HOSTS:
        return False
    return (reg.hostname, reg.path, reg.query) == (
        req.hostname,
        req.path,
        req.query,
    ) and not req.fragment


async def validate_client(conn: Connection, query: list[tuple[str, str]]) -> Client:
    """Find the client and confirm the redirect URI exactly (SDD §4.1).

    Raises:
        ClientRequestError: Unknown, inactive or SERVICE client; missing, duplicated or
            unregistered redirect URI. Never redirect on these.
    """
    for name in ("client_id", "redirect_uri"):
        if sum(1 for k, _ in query if k == name) != 1:
            raise ClientRequestError(f"{name} missing or repeated")
    client_id = _single(query, "client_id") or ""
    redirect_uri = _single(query, "redirect_uri") or ""
    if len(client_id) > MAX_CLIENT_ID or len(redirect_uri) > MAX_REDIRECT_URI:
        raise ClientRequestError("parameter too long")
    app = await (
        await conn.execute(
            "SELECT id, client_id, application_type, status FROM central_iam.applications "
            "WHERE client_id = %s",
            (client_id,),
        )
    ).fetchone()
    if app is None or app["status"] != "ACTIVE" or app["application_type"] == "SERVICE":
        raise ClientRequestError("unknown, inactive or SERVICE client")
    registered = [
        r["redirect_uri"]
        for r in await (
            await conn.execute(
                "SELECT redirect_uri FROM central_iam.application_redirect_uris "
                "WHERE application_id = %s AND uri_type = 'LOGIN'",
                (app["id"],),
            )
        ).fetchall()
    ]
    exact = redirect_uri in registered  # exact string match (SDD §3.3)
    loopback = app["application_type"] == "NATIVE" and any(
        _loopback_match(r, redirect_uri) for r in registered
    )
    if not (exact or loopback):
        raise ClientRequestError("redirect_uri is not registered for the client")
    return Client(
        application_id=app["id"],
        client_id=app["client_id"],
        application_type=app["application_type"],
        redirect_uri=redirect_uri,
    )


# ---------------------------------------------------------------- the rest of the request


async def validate_request(
    conn: Connection, client: Client, query: list[tuple[str, str]]
) -> AuthorizeRequest:
    """Validate everything after the client (errors go back to the redirect URI).

    Raises:
        AuthorizeError: invalid_request, unsupported_response_type, invalid_scope,
            invalid_target.
    """
    names = [k for k, _ in query]
    if any(names.count(n) > 1 for n in _SINGLE_VALUED):
        raise AuthorizeError("invalid_request", "A parameter was repeated.")

    def get(name: str) -> str | None:
        return _single(query, name)

    state = get("state")
    if not state or len(state) > MAX_STATE:
        raise AuthorizeError("invalid_request", "state is required (at most 512 characters).")
    if get("response_type") != "code":
        raise AuthorizeError("unsupported_response_type", "Only response_type=code is supported.")
    if get("response_mode") not in (None, "query"):
        raise AuthorizeError("invalid_request", "Only response_mode=query is supported.")
    challenge = get("code_challenge")
    if (
        get("code_challenge_method") != "S256"
        or not challenge
        or not _PKCE_CHALLENGE.match(challenge)
    ):
        raise AuthorizeError("invalid_request", "PKCE with code_challenge_method=S256 is required.")

    scopes = tuple(dict.fromkeys((get("scope") or "").split()))
    if not scopes or not all(_SCOPE_TOKEN.match(s) for s in scopes):
        raise AuthorizeError("invalid_scope", "scope is required.")
    if "offline_access" in scopes:
        raise AuthorizeError("invalid_scope", "offline_access is not supported.")
    nonce = get("nonce")
    if "openid" in scopes and (not nonce or len(nonce) > MAX_NONCE):
        raise AuthorizeError("invalid_request", "nonce is required with openid.")

    resources = tuple(dict.fromkeys(v for k, v in query if k == "resource"))
    api_scopes = api_scopes_of(scopes)
    await _check_resources(conn, resources, api_scopes)

    prompt = get("prompt")
    if prompt not in (None, "none", "login"):
        raise AuthorizeError("invalid_request", "prompt must be none or login.")
    max_age_raw = get("max_age")
    max_age: int | None = None
    if max_age_raw is not None:
        if not max_age_raw.isdigit() or len(max_age_raw) > MAX_AGE_DIGITS:
            raise AuthorizeError("invalid_request", "max_age must be a non-negative integer.")
        max_age = int(max_age_raw)
    login_hint, tenant_hint = _hints(get("login_hint"), get("tenant_hint"))

    return AuthorizeRequest(
        client=client,
        state=state,
        nonce=nonce,
        code_challenge=challenge,
        scopes=scopes,
        resources=resources,
        prompt=prompt,
        max_age=max_age,
        login_hint=login_hint,
        tenant_hint=tenant_hint,
    )


def _hints(login_hint: str | None, tenant_hint: str | None) -> tuple[str | None, str | None]:
    """Hints are routing only (ADR-021): malformed ones are ignored, not errors."""
    if login_hint is not None and len(login_hint) > MAX_LOGIN_HINT:
        login_hint = None
    key = tenant_hint.lower() if tenant_hint is not None else None
    return login_hint, key if key is not None and _TENANT_KEY.match(key) else None


async def _check_resources(
    conn: Connection, resources: tuple[str, ...], api_scopes: list[str]
) -> None:
    """RFC 8707: each resource is a registered ACTIVE API; API scopes belong to them (ADR-023)."""
    if api_scopes and not resources:
        raise AuthorizeError("invalid_target", "API scopes need a resource parameter.")
    for resource in resources:
        parts = urlsplit(resource)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.fragment
            or len(resource) > MAX_RESOURCE_LENGTH
        ):
            raise AuthorizeError("invalid_target", "resource must be an absolute https URI.")
    if not resources:
        return
    rows = await (
        await conn.execute(
            "SELECT r.audience, s.scope_value FROM central_iam.api_resources r "
            "LEFT JOIN central_iam.oauth_scopes s ON s.resource_id = r.id AND s.status = 'ACTIVE' "
            "WHERE r.audience = ANY(%s) AND r.status = 'ACTIVE'",
            (list(resources),),
        )
    ).fetchall()
    known = {r["audience"] for r in rows}
    if known != set(resources):
        raise AuthorizeError("invalid_target", "A requested resource is not available.")
    allowed = {r["scope_value"] for r in rows if r["scope_value"]}
    if any(s not in allowed for s in api_scopes):
        raise AuthorizeError(
            "invalid_scope", "A requested scope does not belong to the requested resources."
        )


# ---------------------------------------------------------------- home-realm discovery (ADR-021)


def domain_of(value: str) -> str | None:
    """The domain of a work email (or a bare domain), if it looks valid."""
    candidate = value.strip().lower().rsplit("@", 1)[-1]
    return candidate if _DOMAIN.match(candidate) else None


async def resolve_tenant(
    conn: Connection, *, tenant_hint: str | None, login_hint: str | None
) -> UUID | None:
    """Route by ``tenant_hint`` (tenant key), then the ``login_hint`` domain (verified only).

    Uses only the ``resolve_*`` functions (no tenant context exists yet). Returns
    an ACTIVE tenant or None; callers never learn why a hint didn't resolve.
    """
    if tenant_hint:
        row = await (
            await conn.execute(
                "SELECT tenant_id, tenant_status FROM central_iam.resolve_tenant_by_key(%s)",
                (tenant_hint,),
            )
        ).fetchone()
        if row is not None and row["tenant_status"] == "ACTIVE":
            return UUID(str(row["tenant_id"]))
    if login_hint and (domain := domain_of(login_hint)):
        return await resolve_by_domain(conn, domain)
    return None


async def resolve_by_domain(conn: Connection, domain: str) -> UUID | None:
    """An ACTIVE tenant owning the verified ``domain``, else None."""
    row = await (
        await conn.execute(
            "SELECT tenant_id, tenant_status "
            "FROM central_iam.resolve_tenant_by_verified_domain(%s)",
            (domain,),
        )
    ).fetchone()
    if row is not None and row["tenant_status"] == "ACTIVE":
        return UUID(str(row["tenant_id"]))
    return None


async def resolve_key_or_email(conn: Connection, value: str) -> UUID | None:
    """Organization-selection input: a tenant key, or a work email / domain."""
    text = value.strip().lower()
    if _TENANT_KEY.match(text):
        row = await (
            await conn.execute(
                "SELECT tenant_id, tenant_status FROM central_iam.resolve_tenant_by_key(%s)",
                (text,),
            )
        ).fetchone()
        if row is not None and row["tenant_status"] == "ACTIVE":
            return UUID(str(row["tenant_id"]))
    domain = domain_of(text)
    return await resolve_by_domain(conn, domain) if domain else None


# ---------------------------------------------------------------- tenant-scoped checks


@dataclass(frozen=True, slots=True)
class TenantRoute:
    """What the upstream redirect needs, read in the resolved tenant's context."""

    tenant_id: UUID
    identity_provider_id: UUID
    entra_tenant_id: UUID
    entra_client_id: UUID | None  # None: the platform app (ADR-018)
    minimum_assurance: str
    assurance_context_map: dict[str, Any]


def api_scopes_of(scopes: list[str] | tuple[str, ...]) -> list[str]:
    """The requested scopes that belong to API resources (not OIDC scopes)."""
    return [s for s in scopes if s not in OIDC_SCOPES]


async def tenant_route(
    conn: Connection,
    tenant_id: UUID,
    application_id: UUID,
    *,
    resources: list[str] | tuple[str, ...] = (),
    scopes: list[str] | tuple[str, ...] = (),
) -> TenantRoute:
    """Tenant ACTIVE, application access ACTIVE and unexpired, resource and scope grants
    APPROVED, one ACTIVE IdP (SDD §3.2, §4.1). Used for fresh sign-in and SSO reuse.

    Must run in a transaction whose tenant context is ``tenant_id``.

    Raises:
        AuthorizeError: access_denied (generic) if any check fails.
    """
    row = await (
        await conn.execute(
            "SELECT t.status AS tenant_status, "
            "  (SELECT a.status = 'ACTIVE' AND (a.expires_at IS NULL OR a.expires_at > now()) "
            "     FROM central_iam.application_tenant_access a "
            "    WHERE a.application_id = %s) AS access_ok, "
            "  (SELECT p.policy_config ->> 'minimum_assurance' FROM central_iam.tenant_policies p "
            "     WHERE p.status = 'ACTIVE' LIMIT 1) AS minimum_assurance "
            "FROM central_iam.tenants t WHERE t.id = %s",
            (application_id, tenant_id),
        )
    ).fetchone()
    if row is None or row["tenant_status"] != "ACTIVE" or not row["access_ok"]:
        raise AuthorizeError(
            "access_denied", "The application is not available for your organization."
        )
    if not await requested_grants_approved(conn, application_id, resources, api_scopes_of(scopes)):
        raise AuthorizeError(
            "access_denied", "The application is not allowed to request this access."
        )
    idps = await (
        await conn.execute(
            "SELECT id, entra_tenant_id, app_ownership, entra_client_id, assurance_context_map "
            "FROM central_iam.identity_providers WHERE status = 'ACTIVE'"
        )
    ).fetchall()
    if len(idps) != 1:
        raise AuthorizeError(
            "access_denied", "The application is not available for your organization."
        )
    idp: dict[str, Any] = idps[0]
    return TenantRoute(
        tenant_id=tenant_id,
        identity_provider_id=idp["id"],
        entra_tenant_id=idp["entra_tenant_id"],
        entra_client_id=idp["entra_client_id"] if idp["app_ownership"] == "CUSTOMER_APP" else None,
        minimum_assurance=row["minimum_assurance"] or "MFA",
        assurance_context_map=dict(idp["assurance_context_map"] or {}),
    )
