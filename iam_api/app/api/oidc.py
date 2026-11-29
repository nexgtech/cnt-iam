"""Browser-facing OIDC endpoints: ``/iam/authorize`` (Sprint 2 step 3; SDD §4.1-4.3).

The request is validated, the tenant resolved (ADR-021), a 10-minute single-use
transaction stored, and the browser sent to the tenant's Entra directory with
PKCE, ``state`` and ``nonce``. Tokens are never issued here.
"""

import hmac
import logging
import secrets
import time
from typing import Any
from urllib.parse import parse_qsl, urlsplit
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse, Response

from app.core.config import Settings
from app.core.database import Database
from app.core.request_context import current_correlation_id
from app.domains.federation.entra import EntraDirectory, EntraUnavailableError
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
from app.protocol.errors import AuthorizeError, ClientRequestError
from app.protocol.pages import error_page, organization_page
from app.protocol.transactions import (
    TRANSACTION_COOKIE,
    TRANSACTION_TTL_SECONDS,
    TransactionStore,
    TransactionUnavailableError,
    upstream_pkce,
)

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
