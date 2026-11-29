"""Tenant memberships (``/iam/api/v1/admin/tenants/{tenant_id}/memberships``).

Pre-provisioning by Entra object ID (ADR-020). Reads: TENANT_READ. Writes:
TENANT_WRITE (PLATFORM_ADMIN).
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
    not_found,
    require_if_match,
    set_etag,
    snapshot,
    tenant_scope,
)
from app.core.database import Connection
from app.core.errors import ApiError
from app.domains.federation import service
from app.domains.federation.models import (
    Membership,
    MembershipBulkCreate,
    MembershipBulkResult,
    MembershipCreate,
    MembershipStatus,
    MembershipStatusChange,
    MembershipStatusResult,
    MembershipType,
    MembershipUpdate,
)
from app.domains.tenants.service import get_tenant
from app.security.admin import AdminPrincipal, Capability, require_admin

router = APIRouter(prefix="/tenants/{tenant_id}/memberships", tags=["admin: memberships"])

ReadAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.TENANT_READ))]
WriteAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.TENANT_WRITE))]
RESOURCE = "tenant_membership"


async def _audit_created(conn: Connection, meta: AuditMeta, rows: list[dict[str, object]]) -> None:
    for row in rows:
        await audit(
            conn,
            meta,
            action="tenant_membership.create",
            resource_type=RESOURCE,
            resource_id=row["id"],  # type: ignore[arg-type]
            after=snapshot(row, service.MEMBERSHIP_AUDIT_FIELDS),
        )


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_membership(
    request: Request,
    response: Response,
    tenant_id: UUID,
    body: MembershipCreate,
    admin: WriteAdmin,
) -> Membership:
    """Pre-provision one user by Entra ``oid``."""
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            rows = await service.create_memberships(conn, tenant_id, [body])
            await _audit_created(conn, meta, rows)
    except ApiError as exc:
        await audit_conflict(
            request,
            admin,
            exc,
            tenant_id=tenant_id,
            action="tenant_membership.create",
            resource_type="tenant",
            resource_id=tenant_id,
        )
        raise
    row = rows[0]
    response.headers["Location"] = f"{request.url.path}/{row['id']}"
    set_etag(response, row["version"])
    return Membership.model_validate(row)


@router.post("/bulk", status_code=status.HTTP_201_CREATED)
async def bulk_create_memberships(
    request: Request, tenant_id: UUID, body: MembershipBulkCreate, admin: WriteAdmin
) -> MembershipBulkResult:
    """Pre-provision up to 500 users atomically: all are created or none."""
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            rows = await service.create_memberships(
                conn, tenant_id, body.items, identity_provider_id=body.identity_provider_id
            )
            await _audit_created(conn, meta, rows)
    except ApiError as exc:
        await audit_conflict(
            request,
            admin,
            exc,
            tenant_id=tenant_id,
            action="tenant_membership.bulk_create",
            resource_type="tenant",
            resource_id=tenant_id,
        )
        raise
    return MembershipBulkResult(
        created=len(rows), items=[Membership.model_validate(r) for r in rows]
    )


@router.get("")
async def list_memberships(
    request: Request,
    tenant_id: UUID,
    admin: ReadAdmin,
    membership_status: Annotated[MembershipStatus | None, Query(alias="status")] = None,
    membership_type: MembershipType | None = None,
    oid: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> Page[Membership]:
    """List memberships (oldest first), optionally filtered."""
    async with tenant_scope(request, tenant_id, admin) as conn:
        rows, next_cursor = await service.list_memberships(
            conn,
            status=membership_status,
            membership_type=membership_type,
            oid=oid,
            limit=limit,
            cursor=cursor,
        )
    return Page[Membership](
        items=[Membership.model_validate(r) for r in rows], next_cursor=next_cursor
    )


@router.get("/{membership_id}")
async def get_membership(
    request: Request, response: Response, tenant_id: UUID, membership_id: UUID, admin: ReadAdmin
) -> Membership:
    """One membership."""
    async with tenant_scope(request, tenant_id, admin) as conn:
        row = await service.get_membership(conn, membership_id)
    if row is None:
        raise not_found("membership")
    set_etag(response, row["version"])
    return Membership.model_validate(row)


@router.patch("/{membership_id}")
async def update_membership(
    request: Request,
    response: Response,
    tenant_id: UUID,
    membership_id: UUID,
    body: MembershipUpdate,
    admin: WriteAdmin,
) -> Membership:
    """Change expiry or display attributes. Requires ``If-Match``."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            before, after = await service.update_membership(conn, membership_id, expected, body)
            await audit(
                conn,
                meta,
                action="tenant_membership.update",
                resource_type=RESOURCE,
                resource_id=membership_id,
                before=snapshot(before, service.MEMBERSHIP_AUDIT_FIELDS),
                after=snapshot(after, service.MEMBERSHIP_AUDIT_FIELDS),
            )
    except ApiError as exc:
        await audit_conflict(
            request,
            admin,
            exc,
            tenant_id=tenant_id,
            action="tenant_membership.update",
            resource_type=RESOURCE,
            resource_id=membership_id,
        )
        raise
    set_etag(response, after["version"])
    return Membership.model_validate(after)


@router.post("/{membership_id}/status")
async def change_membership_status(
    request: Request,
    response: Response,
    tenant_id: UUID,
    membership_id: UUID,
    body: MembershipStatusChange,
    admin: WriteAdmin,
) -> MembershipStatusResult:
    """Suspend, revoke or reactivate. Leaving ACTIVE revokes the member's sessions."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            tenant = await get_tenant(conn, tenant_id)
            assert tenant is not None  # noqa: S101 - tenant context exists
            before, after, counts = await service.change_membership_status(
                conn, tenant, membership_id, expected, body, actor_principal_id=admin.principal_id
            )
            await audit(
                conn,
                meta,
                action="tenant_membership.status_change",
                resource_type=RESOURCE,
                resource_id=membership_id,
                before=snapshot(before, service.MEMBERSHIP_AUDIT_FIELDS),
                after=snapshot(after, service.MEMBERSHIP_AUDIT_FIELDS),
                metadata={"reason": body.reason, **counts.as_metadata()},
            )
    except ApiError as exc:
        await audit_conflict(
            request,
            admin,
            exc,
            tenant_id=tenant_id,
            action="tenant_membership.status_change",
            resource_type=RESOURCE,
            resource_id=membership_id,
        )
        raise
    set_etag(response, after["version"])
    return MembershipStatusResult(
        membership=Membership.model_validate(after),
        revoked_sso_sessions=counts.sso_sessions,
        queued_logout_notifications=counts.logout_notifications,
    )
