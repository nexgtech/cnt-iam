"""Global applications (``/iam/api/v1/admin/applications``), Sprint 1 step 5.

Registration, redirect URIs, lifecycle and client credentials (ADR-007,
ADR-025, ADR-026). Reads: any admin role (APPLICATION_READ). Writes:
PLATFORM_ADMIN (APPLICATION_WRITE), per SDD §13.3.

Applications are global, so requests run in a platform transaction; audit
events carry no tenant, except a SERVICE application's creation, which is
recorded in its bound tenant.
"""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Body, Depends, Query, Request, Response, status

from app.api.admin.common import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    AuditMeta,
    Page,
    admin_db,
    audit,
    audit_conflict,
    not_found,
    require_if_match,
    set_etag,
    snapshot,
)
from app.core.errors import ApiError
from app.domains.applications import service
from app.domains.applications.models import (
    ACCESS_ENDING_STATUSES,
    Application,
    ApplicationCreate,
    ApplicationStatus,
    ApplicationStatusChange,
    ApplicationStatusResult,
    ApplicationType,
    ApplicationUpdate,
    Credential,
    CredentialCreate,
    CredentialCreated,
    CredentialRevoke,
    RedirectUrisReplace,
)
from app.security.admin import AdminAuthorizer, AdminPrincipal, Capability, require_admin
from app.security.client_secrets import ClientSecretKeyring

router = APIRouter(prefix="/applications", tags=["admin: applications"])

ReadAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.APPLICATION_READ))]
WriteAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.APPLICATION_WRITE))]
RESOURCE = "application"
CREDENTIAL = "application_credential"


async def _conflict_audited(
    request: Request, admin: AdminPrincipal, exc: ApiError, action: str, resource_id: UUID
) -> None:
    await audit_conflict(
        request,
        admin,
        exc,
        tenant_id=None,
        action=action,
        resource_type=RESOURCE,
        resource_id=resource_id,
    )


# ---------------------------------------------------------------- applications


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_application(
    request: Request, response: Response, body: ApplicationCreate, admin: WriteAdmin
) -> Application:
    """Register an application in ``PENDING``. Central IAM generates the ``client_id``."""
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            row = await service.create_application(conn, body, admin.principal_id)
            await audit(
                conn,
                meta,
                action="application.create",
                resource_type=RESOURCE,
                resource_id=row["id"],
                after={
                    **(snapshot(row, service.APP_AUDIT_FIELDS) or {}),
                    "redirect_uris": row["redirect_uris"],
                    "post_logout_redirect_uris": row["post_logout_redirect_uris"],
                },
            )
    except ApiError as exc:
        # Only a SERVICE registration can conflict (its tenant can't take services).
        if body.service_tenant_id is not None:
            await audit_conflict(
                request,
                admin,
                exc,
                tenant_id=body.service_tenant_id,
                action="application.create",
                resource_type="tenant",
                resource_id=body.service_tenant_id,
            )
        raise
    response.headers["Location"] = f"{request.url.path}/{row['id']}"
    set_etag(response, row["version"])
    return Application.model_validate(row)


@router.get("")
async def list_applications(
    request: Request,
    admin: ReadAdmin,
    app_status: Annotated[ApplicationStatus | None, Query(alias="status")] = None,
    application_type: ApplicationType | None = None,
    sort: Literal["name", "created_at", "client_id"] = "name",
    order: Literal["asc", "desc"] = "asc",
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> Page[Application]:
    """List applications, keyset-paginated over an allowlisted sort column."""
    async with admin_db(request).platform_transaction(admin.principal_id) as conn:
        rows, next_cursor = await service.list_applications(
            conn,
            status=app_status,
            application_type=application_type,
            sort=sort,
            order=order,
            limit=limit,
            cursor=cursor,
        )
    return Page[Application](
        items=[Application.model_validate(r) for r in rows], next_cursor=next_cursor
    )


@router.get("/{app_id}")
async def get_application(
    request: Request, response: Response, app_id: UUID, admin: ReadAdmin
) -> Application:
    """One application, with its ETag."""
    async with admin_db(request).platform_transaction(admin.principal_id) as conn:
        row = await service.get_application(conn, app_id)
    if row is None:
        raise not_found(RESOURCE)
    set_etag(response, row["version"])
    return Application.model_validate(row)


@router.patch("/{app_id}")
async def update_application(
    request: Request,
    response: Response,
    app_id: UUID,
    body: ApplicationUpdate,
    admin: WriteAdmin,
) -> Application:
    """Change name, owner, refresh-token use or back-channel logout URI. Needs ``If-Match``."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            before, after = await service.update_application(conn, app_id, expected, body)
            await audit(
                conn,
                meta,
                action="application.update",
                resource_type=RESOURCE,
                resource_id=app_id,
                before=snapshot(before, service.APP_AUDIT_FIELDS),
                after=snapshot(after, service.APP_AUDIT_FIELDS),
            )
    except ApiError as exc:
        await _conflict_audited(request, admin, exc, "application.update", app_id)
        raise
    set_etag(response, after["version"])
    return Application.model_validate(after)


@router.put("/{app_id}/redirect-uris")
async def replace_redirect_uris(
    request: Request,
    response: Response,
    app_id: UUID,
    body: RedirectUrisReplace,
    admin: WriteAdmin,
) -> Application:
    """Replace the login and post-logout redirect URI lists (exact match). Needs ``If-Match``."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            before, after = await service.replace_redirect_uris(conn, app_id, expected, body)
            await audit(
                conn,
                meta,
                action="application.redirect_uris_replace",
                resource_type=RESOURCE,
                resource_id=app_id,
                before={
                    "redirect_uris": before["redirect_uris"],
                    "post_logout_redirect_uris": before["post_logout_redirect_uris"],
                },
                after={
                    "redirect_uris": after["redirect_uris"],
                    "post_logout_redirect_uris": after["post_logout_redirect_uris"],
                },
            )
    except ApiError as exc:
        await _conflict_audited(request, admin, exc, "application.redirect_uris_replace", app_id)
        raise
    set_etag(response, after["version"])
    return Application.model_validate(after)


@router.post("/{app_id}/status")
async def change_application_status(
    request: Request,
    response: Response,
    app_id: UUID,
    body: ApplicationStatusChange,
    admin: WriteAdmin,
) -> ApplicationStatusResult:
    """Activate, disable or retire. Needs ``If-Match``.

    Disabling or retiring is high-impact (authentication within 15 minutes,
    ADR-029; SDD §13): leaving ACTIVE ends the application's sessions in every
    tenant, with back-channel logout. RETIRED also revokes its credentials.
    """
    if body.status in ACCESS_ENDING_STATUSES:
        authorizer: AdminAuthorizer = request.app.state.admin_authorizer
        authorizer.require_recent_authentication(admin)
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            before, after, counts, revoked_credentials = await service.change_status(
                conn, app_id, expected, body, admin.principal_id
            )
            await audit(
                conn,
                meta,
                action="application.status_change",
                resource_type=RESOURCE,
                resource_id=app_id,
                before=snapshot(before, service.APP_AUDIT_FIELDS),
                after=snapshot(after, service.APP_AUDIT_FIELDS),
                metadata={
                    "reason": body.reason,
                    "revoked_application_sessions": counts.application_sessions,
                    "revoked_refresh_token_families": counts.refresh_token_families,
                    "revoked_refresh_tokens": counts.refresh_tokens,
                    "queued_logout_notifications": counts.logout_notifications,
                    "revoked_credentials": revoked_credentials,
                },
            )
    except ApiError as exc:
        await _conflict_audited(request, admin, exc, "application.status_change", app_id)
        raise
    set_etag(response, after["version"])
    return ApplicationStatusResult(
        application=Application.model_validate(after),
        revoked_application_sessions=counts.application_sessions,
        revoked_refresh_token_families=counts.refresh_token_families,
        queued_logout_notifications=counts.logout_notifications,
        revoked_credentials=revoked_credentials,
    )


# ---------------------------------------------------------------- credentials


@router.get("/{app_id}/credentials")
async def list_credentials(request: Request, app_id: UUID, admin: ReadAdmin) -> list[Credential]:
    """The application's credentials. Never includes secrets or digests."""
    async with admin_db(request).platform_transaction(admin.principal_id) as conn:
        if await service.get_application(conn, app_id) is None:
            raise not_found(RESOURCE)
        rows = await service.list_credentials(conn, app_id)
    return [Credential.model_validate(r) for r in rows]


@router.post("/{app_id}/credentials", status_code=status.HTTP_201_CREATED)
async def add_credential(
    request: Request,
    response: Response,
    app_id: UUID,
    body: Annotated[CredentialCreate, Body()],
    admin: WriteAdmin,
) -> CredentialCreated:
    """Add a credential for the application's auth method (at most two active).

    For ``CLIENT_SECRET`` the response carries the secret **once**; only its
    keyed digest is stored. The response is never cached.
    """
    response.headers["Cache-Control"] = "no-store"
    meta = AuditMeta.from_request(request)
    settings = request.app.state.settings
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            row, secret = await service.add_credential(
                conn, app_id, body, lambda: ClientSecretKeyring.from_settings(settings)
            )
            await audit(
                conn,
                meta,
                action="application.credential_add",
                resource_type=CREDENTIAL,
                resource_id=row["id"],
                after=snapshot(row, service.CREDENTIAL_AUDIT_FIELDS),
                metadata={"application_id": str(app_id)},
            )
    except ApiError as exc:
        await _conflict_audited(request, admin, exc, "application.credential_add", app_id)
        raise
    response.headers["Location"] = f"{request.url.path}/{row['id']}"
    return CredentialCreated(credential=Credential.model_validate(row), client_secret=secret)


@router.post("/{app_id}/credentials/{credential_id}/revoke")
async def revoke_credential(
    request: Request,
    app_id: UUID,
    credential_id: UUID,
    body: CredentialRevoke,
    admin: WriteAdmin,
) -> Credential:
    """Revoke a credential. The last usable credential of an ACTIVE application is kept."""
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            before, after = await service.revoke_credential(conn, app_id, credential_id)
            await audit(
                conn,
                meta,
                action="application.credential_revoke",
                resource_type=CREDENTIAL,
                resource_id=credential_id,
                before=snapshot(before, service.CREDENTIAL_AUDIT_FIELDS),
                after=snapshot(after, service.CREDENTIAL_AUDIT_FIELDS),
                metadata={"application_id": str(app_id), "reason": body.reason},
            )
    except ApiError as exc:
        await _conflict_audited(request, admin, exc, "application.credential_revoke", app_id)
        raise
    return Credential.model_validate(after)
