"""Browser-facing OIDC endpoints: ``/iam/authorize`` (Sprint 2 step 3; SDD §4.1-4.3).

The request is validated, the tenant resolved (ADR-021), a 10-minute single-use
transaction stored, and the browser sent to the tenant's Entra directory with
PKCE, ``state`` and ``nonce``. Tokens are never issued here.
"""

import hmac
import json
import logging
import secrets
import time
from typing import Any
from urllib.parse import parse_qsl, urlsplit
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse, Response
from psycopg.types.json import Jsonb

from app.api.admin.common import AuditMeta
from app.core.config import Settings
from app.core.database import Database
from app.core.key_vault import SecretStoreError
from app.core.request_context import current_correlation_id
from app.core.secrets import SecretReferenceError
from app.domains.federation.entra import (
    EntraDirectory,
    EntraIdentity,
    EntraTokenError,
    EntraUnavailableError,
)
from app.protocol.authorize import (
    AuthorizeRequest,
    error_redirect,
    resolve_key_or_email,
    resolve_tenant,
    tenant_route,
    validate_client,
    validate_request,
    with_query,
)
from app.protocol.callback import (
    Denied,
    EntraCodeError,
    SignedInUser,
    assurance_level,
    context_for,
    map_identity,
    redeem_code,
    required_level,
)
from app.protocol.errors import AuthorizeError, ClientRequestError
from app.protocol.pages import error_page, organization_page, signed_in_page
from app.protocol.transactions import (
    TRANSACTION_COOKIE,
    TRANSACTION_TTL_SECONDS,
    TransactionStore,
    TransactionUnavailableError,
    upstream_pkce,
)
from app.security.assurance import AssuranceLevel

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/iam", tags=["oidc"])

UPSTREAM_SCOPE = "openid profile email"
_NO_STORE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def _callback_uri(settings: Settings) -> str:
    return f"{settings.iam_issuer}/callback/entra"


def _set_transaction_cookie(response: Response, value: str) -> None:
    # __Host-: Secure, Path=/, no Domain. Lax so the top-level return from Entra carries it.
    response.set_cookie(
        TRANSACTION_COOKIE,
        value,
        max_age=TRANSACTION_TTL_SECONDS,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )


def _redirect_error(
    request: Request, record: dict[str, Any], error: AuthorizeError
) -> RedirectResponse:
    logger.info("authorization request rejected", extra={"error": error.error})
    location = error_redirect(
        record["redirect_uri"],
        error=error.error,
        description=error.description,
        state=record["state"],
        issuer=_settings(request).iam_issuer,
    )
    return RedirectResponse(location, status_code=302, headers=_NO_STORE)


def _record(req: AuthorizeRequest) -> dict[str, Any]:
    return {
        "v": 1,
        "client_id": req.client.client_id,
        "application_id": str(req.client.application_id),
        "redirect_uri": req.client.redirect_uri,
        "state": req.state,
        "nonce": req.nonce,
        "code_challenge": req.code_challenge,
        "scopes": list(req.scopes),
        "resources": list(req.resources),
        "prompt": req.prompt,
        "max_age": req.max_age,
        "login_hint": req.login_hint,
        "csrf": secrets.token_urlsafe(32),
        "created_at": int(time.time()),
        "tenant_id": None,
    }


@router.get("/authorize")
async def authorize(request: Request) -> Response:
    """Start sign-in: validate, resolve the tenant, then redirect to Entra."""
    query = parse_qsl(request.url.query, keep_blank_values=True)
    database: Database = request.app.state.database
    async with database.platform_transaction() as conn:
        try:
            client = await validate_client(conn, query)
        except ClientRequestError as exc:
            logger.info(
                "authorization request refused before redirect", extra={"reason": exc.reason}
            )
            return error_page(current_correlation_id())
        redirect_ctx = {"redirect_uri": client.redirect_uri, "state": dict(query).get("state")}
        try:
            req = await validate_request(conn, client, query)
            tenant_id = await resolve_tenant(
                conn, tenant_hint=req.tenant_hint, login_hint=req.login_hint
            )
        except AuthorizeError as exc:
            return _redirect_error(request, redirect_ctx, exc)
    record = _record(req)
    if tenant_id is None:
        return await _ask_for_organization(request, record)
    return await _go_upstream(request, record, tenant_id, cookie=None)


async def _ask_for_organization(request: Request, record: dict[str, Any]) -> Response:
    store: TransactionStore = request.app.state.transactions
    try:
        cookie = await store.create(record)
    except TransactionUnavailableError:
        return _redirect_error(
            request, record, AuthorizeError("temporarily_unavailable", "Please try again.")
        )
    response = organization_page(record["csrf"], not_found=False)
    _set_transaction_cookie(response, cookie)
    return response


@router.post("/authorize/organization")
async def choose_organization(request: Request) -> Response:
    """Organization selection (ADR-021 step 4): work email or organization key."""
    checked = await _checked_organization_form(request)
    if isinstance(checked, Response):
        return checked
    form, record, cookie = checked
    database: Database = request.app.state.database
    async with database.platform_transaction() as conn:
        tenant_id = await resolve_key_or_email(conn, form.get("organization", "")[:254])
    if tenant_id is None:
        # Same answer for unknown, unverified and inactive (BRD 12.3).
        return organization_page(record["csrf"], not_found=True)
    return await _go_upstream(request, record, tenant_id, cookie=cookie)


async def _checked_organization_form(
    request: Request,
) -> Response | tuple[dict[str, str], dict[str, Any], str]:
    """Origin, content type, a live transaction at this step, and its CSRF token."""
    origin = request.headers.get("origin")
    if origin is not None and origin != _origin(_settings(request).iam_issuer):
        return error_page(current_correlation_id())
    content_type = request.headers.get("content-type", "").split(";")[0].strip()
    if content_type != "application/x-www-form-urlencoded":
        return error_page(current_correlation_id(), status=415)
    form = dict(
        parse_qsl((await request.body()).decode("utf-8", "replace"), keep_blank_values=True)
    )
    store: TransactionStore = request.app.state.transactions
    cookie = request.cookies.get(TRANSACTION_COOKIE)
    try:
        record = await store.get(cookie)
    except TransactionUnavailableError:
        return error_page(current_correlation_id(), status=503)
    if cookie is None or record is None or record.get("tenant_id") is not None:
        return error_page(current_correlation_id())  # expired, or not at this step
    if not hmac.compare_digest(form.get("csrf", "").encode(), str(record["csrf"]).encode()):
        return error_page(current_correlation_id())
    return form, record, cookie


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


async def _go_upstream(
    request: Request, record: dict[str, Any], tenant_id: UUID, *, cookie: str | None
) -> Response:
    """Tenant checks, transaction, and the redirect to the tenant's Entra directory."""
    settings = _settings(request)
    database: Database = request.app.state.database
    try:
        async with database.tenant_transaction(tenant_id) as conn:
            route = await tenant_route(conn, tenant_id, UUID(record["application_id"]))
    except AuthorizeError as exc:
        return _redirect_error(request, record, exc)
    entra_client_id = route.entra_client_id or settings.entra_platform_client_id
    if entra_client_id is None:
        logger.error("no Entra client configured for the platform app (ENTRA_PLATFORM_CLIENT_ID)")
        return _redirect_error(
            request, record, AuthorizeError("temporarily_unavailable", "Please try again later.")
        )
    # ADR-022: to prove MFA (or stronger), ask Entra for the mapped Conditional Access
    # context. A tenant that requires it but maps none can never satisfy it: refuse now.
    needed = required_level(route.minimum_assurance)
    acrs_context = context_for(needed, route.assurance_context_map)
    if needed >= AssuranceLevel.MFA and acrs_context is None:
        logger.error(
            "tenant requires MFA but its IdP maps no authentication context",
            extra={"tenant_id": str(tenant_id)},
        )
        return _redirect_error(
            request, record, AuthorizeError("access_denied", "Sign-in is not available yet.")
        )
    directory: EntraDirectory = request.app.state.entra_directory
    try:
        metadata = await directory.metadata(route.entra_tenant_id)
    except EntraUnavailableError:
        logger.warning("Entra metadata unavailable", extra={"tenant_id": str(tenant_id)})
        return _redirect_error(
            request, record, AuthorizeError("temporarily_unavailable", "Please try again later.")
        )

    record.update(
        tenant_id=str(tenant_id),
        identity_provider_id=str(route.identity_provider_id),
        entra_tenant_id=str(route.entra_tenant_id),
        entra_client_id=str(entra_client_id),
        minimum_assurance=route.minimum_assurance,
        upstream_state=secrets.token_urlsafe(32),
        upstream_nonce=secrets.token_urlsafe(32),
    )
    store: TransactionStore = request.app.state.transactions
    try:
        if cookie is None:
            cookie = await store.create(record)
        else:
            await store.update(cookie, record)
    except TransactionUnavailableError:
        return _redirect_error(
            request, record, AuthorizeError("temporarily_unavailable", "Please try again.")
        )
    _, challenge = upstream_pkce(cookie)
    params = {
        "client_id": str(entra_client_id),
        "response_type": "code",
        "redirect_uri": _callback_uri(settings),
        "response_mode": "query",
        "scope": UPSTREAM_SCOPE,
        "state": record["upstream_state"],
        "nonce": record["upstream_nonce"],
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if needed >= AssuranceLevel.MFA and acrs_context is not None:
        params["claims"] = json.dumps(
            {"id_token": {"acrs": {"essential": True, "value": acrs_context}}},
            separators=(",", ":"),
        )
    if record.get("prompt") == "login":
        params["prompt"] = "login"
    if record.get("max_age") is not None:
        params["max_age"] = str(record["max_age"])
    if record.get("login_hint"):
        params["login_hint"] = record["login_hint"]
    response = RedirectResponse(
        with_query(metadata.authorization_endpoint, params), status_code=302, headers=_NO_STORE
    )
    _set_transaction_cookie(response, cookie)
    return response


# ---------------------------------------------------------------- the Entra callback (step 4)

_ENTRA_USER_ERRORS = {"access_denied", "login_required", "interaction_required", "consent_required"}


@router.get("/callback/entra")
async def entra_callback(request: Request) -> Response:
    """Finish the upstream sign-in: transaction, state, code, ID token, membership.

    SDD §4.3-4.4.
    """
    store: TransactionStore = request.app.state.transactions
    cookie = request.cookies.get(TRANSACTION_COOKIE)
    try:
        record = await store.consume(cookie)  # single use, whatever happens next
    except TransactionUnavailableError:
        return error_page(current_correlation_id(), status=503)
    if cookie is None or record is None or record.get("tenant_id") is None:
        return error_page(current_correlation_id())  # no live transaction for this browser
    query = dict(parse_qsl(request.url.query, keep_blank_values=True))
    if not hmac.compare_digest(
        query.get("state", "").encode(), str(record["upstream_state"]).encode()
    ):
        logger.warning("Entra callback state mismatch")
        return _finish(
            request, record, AuthorizeError("access_denied", "The sign-in could not be completed.")
        )
    if "error" in query:
        upstream = query["error"] if query["error"] in _ENTRA_USER_ERRORS else "server_error"
        logger.info("Entra returned an error", extra={"error": upstream})
        error = "access_denied" if upstream != "server_error" else "server_error"
        return _finish(request, record, AuthorizeError(error, "The sign-in was not completed."))
    code = query.get("code")
    if not code:
        return _finish(
            request, record, AuthorizeError("access_denied", "The sign-in was not completed.")
        )
    return await _complete_sign_in(request, record, code, cookie)


def _finish(request: Request, record: dict[str, Any], error: AuthorizeError) -> Response:
    response = _redirect_error(request, record, error)
    response.delete_cookie(TRANSACTION_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return response


async def _complete_sign_in(
    request: Request, record: dict[str, Any], code: str, cookie: str
) -> Response:
    settings = _settings(request)
    database: Database = request.app.state.database
    tenant_id = UUID(record["tenant_id"])
    idp_id = UUID(record["identity_provider_id"])
    async with database.tenant_transaction(tenant_id) as conn:
        config = await _sign_in_config(conn, idp_id)
    if config is None:
        return _finish(
            request, record, AuthorizeError("access_denied", "Sign-in is not available.")
        )
    idp, policy = config
    if idp["app_ownership"] != "CUSTOMER_APP" or idp["client_auth_method"] != "CLIENT_SECRET":
        # The platform app's Key Vault certificate credential (ADR-018/039) is not built yet.
        logger.error(
            "platform-app Entra credential not available yet", extra={"tenant_id": str(tenant_id)}
        )
        return _finish(
            request, record, AuthorizeError("temporarily_unavailable", "Please try again later.")
        )
    upstream = await _upstream_identity(request, record, idp, code, cookie)
    if isinstance(upstream, AuthorizeError):
        return _finish(request, record, upstream)
    identity = upstream

    level = assurance_level(identity, dict(idp["assurance_context_map"] or {}))
    meta = AuditMeta.from_request(request)
    async with database.tenant_transaction(tenant_id) as conn:
        if level < required_level(str(policy.get("minimum_assurance", "MFA"))):
            outcome: SignedInUser | Denied = Denied("insufficient_assurance")
        else:
            outcome = await map_identity(
                conn,
                tenant_id=tenant_id,
                identity_provider_id=idp_id,
                identity=identity,
                policy=policy,
                application_id=UUID(record["application_id"]),
            )
        await _record_sign_in(conn, record, idp_id, outcome, level, meta)
    if isinstance(outcome, Denied):
        logger.info("sign-in denied", extra={"reason": outcome.code})
        return _finish(
            request,
            record,
            AuthorizeError("access_denied", "You don't have access to this application."),
        )
    if not settings.is_local:
        # SSO session and authorization code (step 5, Sprint 3) are not built yet.
        return _finish(
            request, record, AuthorizeError("temporarily_unavailable", "Please try again later.")
        )
    response = signed_in_page(
        display_name=identity.name,
        email=identity.email,
        principal_id=str(outcome.principal_id),
        assurance_level=level.name,
        is_guest=identity.is_guest,
        jit_created=outcome.jit_created,
    )
    response.delete_cookie(TRANSACTION_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return response


async def _upstream_identity(
    request: Request, record: dict[str, Any], idp: dict[str, Any], code: str, cookie: str
) -> EntraIdentity | AuthorizeError:
    """Redeem the code at Entra and validate the ID token (never logs token contents)."""
    entra_tid = UUID(record["entra_tenant_id"])
    client_id = str(idp["entra_client_id"])
    try:
        metadata = await request.app.state.entra_directory.metadata(entra_tid)
        id_token = await redeem_code(
            request.app.state.outbound_http,
            request.app.state.secret_resolver,
            token_endpoint=metadata.token_endpoint,
            client_id=client_id,
            secret_reference=idp["client_secret_reference"],
            code=code,
            redirect_uri=_callback_uri(_settings(request)),
            code_verifier=upstream_pkce(cookie)[0],
        )
        identity: EntraIdentity = await request.app.state.entra_validator.validate_id_token(
            id_token, tid=entra_tid, client_id=client_id, nonce=record["upstream_nonce"]
        )
    except (EntraUnavailableError, SecretStoreError, SecretReferenceError) as exc:
        logger.warning("Entra sign-in unavailable", extra={"reason": type(exc).__name__})
        return AuthorizeError("temporarily_unavailable", "Please try again later.")
    except (EntraCodeError, EntraTokenError) as exc:
        logger.warning("Entra sign-in rejected", extra={"reason": str(exc)[:80]})
        return AuthorizeError("access_denied", "The sign-in could not be completed.")
    return identity


async def _sign_in_config(conn: Any, idp_id: UUID) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The IdP (still ACTIVE) and the tenant's active policy, read fresh at callback time."""
    idp = await (
        await conn.execute(
            "SELECT app_ownership, client_auth_method, entra_client_id, client_secret_reference, "
            "assurance_context_map FROM central_iam.identity_providers "
            "WHERE id = %s AND status = 'ACTIVE'",
            (idp_id,),
        )
    ).fetchone()
    policy = await (
        await conn.execute(
            "SELECT policy_config FROM central_iam.tenant_policies WHERE status = 'ACTIVE' LIMIT 1"
        )
    ).fetchone()
    if idp is None or policy is None:
        return None
    return dict(idp), dict(policy["policy_config"])


async def _record_sign_in(
    conn: Any,
    record: dict[str, Any],
    idp_id: UUID,
    outcome: "SignedInUser | Denied",
    level: AssuranceLevel,
    meta: AuditMeta,
) -> None:
    """Auth event (and, for a JIT membership, an audit event) in the same transaction (ADR-027)."""
    principal = outcome.principal_id
    if isinstance(outcome, SignedInUser) and outcome.jit_created:
        # The new principal is the actor of its own JIT membership (ADR-020).
        await conn.execute(
            "SELECT central_iam.set_request_context(%s, %s)", (UUID(record["tenant_id"]), principal)
        )
        await conn.execute(
            "SELECT central_iam.record_audit_event(p_actor_type => 'USER', "
            "p_action => 'membership.jit_create', p_resource_type => 'tenant_membership', "
            "p_resource_id => %s, p_outcome => 'SUCCESS', p_after_state => %s, "
            "p_event_metadata => '{}'::jsonb, p_correlation_id => %s, p_source_ip => %s::inet, "
            "p_user_agent => %s)",
            (
                outcome.membership_id,
                Jsonb({"principal_id": str(principal), "source": "JIT"}),
                meta.correlation_id,
                meta.source_ip,
                meta.user_agent,
            ),
        )
    denied = isinstance(outcome, Denied)
    await conn.execute(
        "SELECT central_iam.record_auth_event(p_event_type => 'LOGIN', p_outcome => %s, "
        "p_failure_code => %s, p_principal_id => %s, p_identity_provider_id => %s, "
        "p_application_id => %s, p_assurance_level => %s, p_event_metadata => %s, "
        "p_correlation_id => %s, p_source_ip => %s::inet, p_user_agent => %s)",
        (
            "DENIED" if denied else "SUCCESS",
            outcome.code if isinstance(outcome, Denied) else None,
            principal,
            idp_id,
            UUID(record["application_id"]),
            level.name,
            Jsonb({"jit_created": isinstance(outcome, SignedInUser) and outcome.jit_created}),
            meta.correlation_id,
            meta.source_ip,
            meta.user_agent,
        ),
    )
