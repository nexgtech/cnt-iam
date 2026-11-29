"""Tenant application access and user assignments, Sprint 1 step 6.

``/iam/api/v1/admin/tenants/{tenant_id}/applications`` (ADR-007, ADR-030).
Access: APPLICATION_READ / APPLICATION_WRITE. Assignments: TENANT_READ /
TENANT_WRITE (SDD §13.3; both writes are PLATFORM_ADMIN). Every request runs in
a transaction scoped to the tenant in the path, so RLS confines it to that tenant.
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status

from app.api.admin.common import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    AuditMeta,
    Page,
    audit,
    audit_conflict,
    require_if_match,
    set_etag,
    snapshot,
    tenant_scope,
)
from app.core.errors import ApiError
from app.domains.access import service
from app.domains.access.models import (
    ACCESS_ENDING_STATUSES,
    AccessGrant,
    AccessUpdate,
    Assignment,
    AssignmentResult,
    TenantApplication,
    TenantApplicationResult,
)
from app.domains.tenants.service import get_tenant
from app.security.admin import AdminAuthorizer, AdminPrincipal, Capability, require_admin

router = APIRouter(
    prefix="/tenants/{tenant_id}/applications", tags=["admin: tenant application access"]
)

AccessRead = Annotated[AdminPrincipal, Depends(require_admin(Capability.APPLICATION_READ))]
AccessWrite = Annotated[AdminPrincipal, Depends(require_admin(Capability.APPLICATION_WRITE))]
AssignRead = Annotated[AdminPrincipal, Depends(require_admin(Capability.TENANT_READ))]
AssignWrite = Annotated[AdminPrincipal, Depends(require_admin(Capability.TENANT_WRITE))]
ACCESS = "tenant_application_access"
ASSIGNMENT = "application_assignment"


def _optional_if_match(request: Request) -> int | None:
    return require_if_match(request) if "if-match" in request.headers else None


async def _audit_rejection(
    request: Request,
    admin: AdminPrincipal,
    exc: ApiError,
    tenant_id: UUID,
    action: str,
    application_id: UUID,
) -> None:
    await audit_conflict(
        request,
        admin,
        exc,
        tenant_id=tenant_id,
        action=action,
        resource_type="application",
        resource_id=application_id,
    )


# ---------------------------------------------------------------- access


@router.get("")
async def list_tenant_applications(
    request: Request, tenant_id: UUID, admin: AccessRead
) -> list[TenantApplication]:
    """Applications with an access record in the tenant (any status)."""
    async with tenant_scope(request, tenant_id, admin) as conn:
        rows = await service.list_access(conn)
    return [TenantApplication.model_validate(r) for r in rows]


@router.get("/{app_id}")
async def get_tenant_application(
    request: Request, response: Response, tenant_id: UUID, app_id: UUID, admin: AccessRead
) -> TenantApplication:
    """The tenant's access to one application, with its ETag."""
    async with tenant_scope(request, tenant_id, admin) as conn:
        row = await service.get_access(conn, app_id)
    if row is None:
        raise ApiError(
            404,
            "TENANT_APPLICATION_NOT_FOUND",
            "The application has no access record in this tenant.",
        )
    set_etag(response, row["version"])
    return TenantApplication.model_validate(row)


@router.put("/{app_id}")
async def grant_tenant_application(
    request: Request,
    response: Response,
    tenant_id: UUID,
    app_id: UUID,
    body: AccessGrant,
    admin: AccessWrite,
) -> TenantApplication:
    """Grant the tenant access to the application (201), or grant it again after it was
    revoked, expired or left pending (200, needs ``If-Match``).

    The acting administrator is recorded as grantor and approver; dual approval
    (FR-APP-006, "where configured") is not configured yet.
    """
    expected = _optional_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            tenant = await get_tenant(conn, tenant_id)
            assert tenant is not None  # noqa: S101 - tenant context exists
            before, after = await service.grant_access(
                conn, tenant, app_id, body, actor=admin.principal_id, expected_version=expected
            )
            await audit(
                conn,
                meta,
                action="tenant_application.grant",
                resource_type=ACCESS,
                resource_id=after["id"],
                before=snapshot(before, service.ACCESS_AUDIT_FIELDS),
                after=snapshot(after, service.ACCESS_AUDIT_FIELDS),
            )
    except ApiError as exc:
        await _audit_rejection(request, admin, exc, tenant_id, "tenant_application.grant", app_id)
        raise
    response.status_code = status.HTTP_201_CREATED if before is None else status.HTTP_200_OK
    if before is None:
        response.headers["Location"] = request.url.path
    set_etag(response, after["version"])
    return TenantApplication.model_validate(after)


@router.patch("/{app_id}")
async def update_tenant_application(
    request: Request,
    response: Response,
    tenant_id: UUID,
    app_id: UUID,
    body: AccessUpdate,
    admin: AccessWrite,
) -> TenantApplicationResult:
    """Suspend, revoke or reactivate access, or change the assignment requirement or
    expiry. Needs ``If-Match``.

    Suspending or revoking is high-impact (authentication within 15 minutes) and ends
    the application's sessions in the tenant. Requiring assignment ends the sessions
    of members who are not assigned.
    """
    if body.status in ACCESS_ENDING_STATUSES:
        authorizer: AdminAuthorizer = request.app.state.admin_authorizer
        authorizer.require_recent_authentication(admin)
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            tenant = await get_tenant(conn, tenant_id)
            assert tenant is not None  # noqa: S101 - tenant context exists
            before, after, counts = await service.update_access(
                conn, tenant, app_id, expected, body
            )
            await audit(
                conn,
                meta,
                action="tenant_application.update",
                resource_type=ACCESS,
                resource_id=after["id"],
                before=snapshot(before, service.ACCESS_AUDIT_FIELDS),
                after=snapshot(after, service.ACCESS_AUDIT_FIELDS),
                metadata={
                    "reason": body.reason,
                    "revoked_application_sessions": counts.application_sessions,
                    "revoked_refresh_token_families": counts.refresh_token_families,
                    "queued_logout_notifications": counts.logout_notifications,
                },
            )
    except ApiError as exc:
        await _audit_rejection(request, admin, exc, tenant_id, "tenant_application.update", app_id)
        raise
    set_etag(response, after["version"])
    return TenantApplicationResult(
        access=TenantApplication.model_validate(after),
        revoked_application_sessions=counts.application_sessions,
        queued_logout_notifications=counts.logout_notifications,
    )


# ---------------------------------------------------------------- assignments


@router.get("/{app_id}/assignments")
async def list_assignments(
    request: Request,
    tenant_id: UUID,
    app_id: UUID,
    admin: AssignRead,
    *,
    active_only: Annotated[bool, Query()] = True,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> Page[Assignment]:
    """Members assigned to the application in the tenant (oldest first)."""
    async with tenant_scope(request, tenant_id, admin) as conn:
        if await service.get_access(conn, app_id) is None:
            raise ApiError(
                404,
                "TENANT_APPLICATION_NOT_FOUND",
                "The application has no access record in this tenant.",
            )
        rows, next_cursor = await service.list_assignments(
            conn, app_id, limit=limit, cursor=cursor, active_only=active_only
        )
    return Page[Assignment](
        items=[Assignment.model_validate(r) for r in rows], next_cursor=next_cursor
    )


@router.put("/{app_id}/assignments/{membership_id}")
async def assign_member(
    request: Request,
    response: Response,
    tenant_id: UUID,
    app_id: UUID,
    membership_id: UUID,
    admin: AssignWrite,
) -> Assignment:
    """Assign a member (201), re-assign a revoked one (200), or confirm an existing
    assignment (200, unchanged and not audited)."""
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            before, after, changed = await service.assign(
                conn, tenant_id, app_id, membership_id, admin.principal_id
            )
            if changed:
                await audit(
                    conn,
                    meta,
                    action="application_assignment.assign",
                    resource_type=ASSIGNMENT,
                    resource_id=after["id"],
                    before=snapshot(before, service.ASSIGNMENT_AUDIT_FIELDS),
                    after=snapshot(after, service.ASSIGNMENT_AUDIT_FIELDS),
                )
    except ApiError as exc:
        await _audit_rejection(
            request, admin, exc, tenant_id, "application_assignment.assign", app_id
        )
        raise
    response.status_code = status.HTTP_201_CREATED if before is None else status.HTTP_200_OK
    return Assignment.model_validate(after)


@router.delete("/{app_id}/assignments/{membership_id}")
async def unassign_member(
    request: Request,
    tenant_id: UUID,
    app_id: UUID,
    membership_id: UUID,
    admin: AssignWrite,
) -> AssignmentResult:
    """Revoke a member's assignment (the record is kept). If the application requires
    assignment in this tenant, the member's sessions of it end now."""
    meta = AuditMeta.from_request(request)
    async with tenant_scope(request, tenant_id, admin) as conn:
        before, after, counts = await service.unassign(conn, tenant_id, app_id, membership_id)
        await audit(
            conn,
            meta,
            action="application_assignment.revoke",
            resource_type=ASSIGNMENT,
            resource_id=after["id"],
            before=snapshot(before, service.ASSIGNMENT_AUDIT_FIELDS),
            after=snapshot(after, service.ASSIGNMENT_AUDIT_FIELDS),
            metadata={
                "revoked_application_sessions": counts.application_sessions,
                "queued_logout_notifications": counts.logout_notifications,
            },
        )
    return AssignmentResult(
        assignment=Assignment.model_validate(after),
        revoked_application_sessions=counts.application_sessions,
        queued_logout_notifications=counts.logout_notifications,
    )
