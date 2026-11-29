"""Global API resource and scope catalog (``/iam/api/v1/admin/api-resources``), step 7.

ADR-023. Reads: any admin role (APPLICATION_READ). Writes: PLATFORM_ADMIN
(APPLICATION_WRITE): the SDD §13.3 row "applications ... grants, API catalog".
"""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status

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
from app.domains.catalog import service
from app.domains.catalog.models import (
    CatalogStatus,
    Resource,
    ResourceCreate,
    ResourceUpdate,
    Scope,
    ScopeCreate,
    ScopeUpdate,
    StatusChange,
)
from app.security.admin import AdminPrincipal, Capability, require_admin

router = APIRouter(prefix="/api-resources", tags=["admin: API catalog"])

ReadAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.APPLICATION_READ))]
WriteAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.APPLICATION_WRITE))]
RESOURCE = "api_resource"
SCOPE = "oauth_scope"


def _resource_snapshot(row: dict[str, object]) -> dict[str, object]:
    out = snapshot(row, service.RESOURCE_AUDIT_FIELDS) or {}
    scopes = row.get("scopes")
    if isinstance(scopes, list):
        out["scopes"] = [s["scope_value"] for s in scopes if isinstance(s, dict)]
    return out


async def _audit_conflict(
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


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_api_resource(
    request: Request, response: Response, body: ResourceCreate, admin: WriteAdmin
) -> Resource:
    """Register an API resource (ACTIVE) and its scopes. Audience and key are immutable."""
    meta = AuditMeta.from_request(request)
    async with admin_db(request).platform_transaction(admin.principal_id) as conn:
        row = await service.create_resource(conn, body)
        await audit(
            conn,
            meta,
            action="api_resource.create",
            resource_type=RESOURCE,
            resource_id=row["id"],
            after=_resource_snapshot(row),
        )
    response.headers["Location"] = f"{request.url.path}/{row['id']}"
    set_etag(response, row["version"])
    return Resource.model_validate(row)


@router.get("")
async def list_api_resources(
    request: Request,
    admin: ReadAdmin,
    resource_status: Annotated[CatalogStatus | None, Query(alias="status")] = None,
    sort: Literal["resource_key", "name", "created_at"] = "resource_key",
    order: Literal["asc", "desc"] = "asc",
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> Page[Resource]:
    """List API resources with their scopes, keyset-paginated."""
    async with admin_db(request).platform_transaction(admin.principal_id) as conn:
        rows, next_cursor = await service.list_resources(
            conn, status=resource_status, sort=sort, order=order, limit=limit, cursor=cursor
        )
    return Page[Resource](items=[Resource.model_validate(r) for r in rows], next_cursor=next_cursor)


@router.get("/{resource_id}")
async def get_api_resource(
    request: Request, response: Response, resource_id: UUID, admin: ReadAdmin
) -> Resource:
    """One API resource with its scopes and ETag."""
    async with admin_db(request).platform_transaction(admin.principal_id) as conn:
        row = await service.get_resource(conn, resource_id)
    if row is None:
        raise not_found(RESOURCE)
    set_etag(response, row["version"])
    return Resource.model_validate(row)


@router.patch("/{resource_id}")
async def update_api_resource(
    request: Request,
    response: Response,
    resource_id: UUID,
    body: ResourceUpdate,
    admin: WriteAdmin,
) -> Resource:
    """Change name, owner or introspection client. Needs ``If-Match``."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            before, after = await service.update_resource(conn, resource_id, expected, body)
            await audit(
                conn,
                meta,
                action="api_resource.update",
                resource_type=RESOURCE,
                resource_id=resource_id,
                before=_resource_snapshot(before),
                after=_resource_snapshot(after),
            )
    except ApiError as exc:
        await _audit_conflict(request, admin, exc, "api_resource.update", resource_id)
        raise
    set_etag(response, after["version"])
    return Resource.model_validate(after)


@router.post("/{resource_id}/status")
async def change_api_resource_status(
    request: Request,
    response: Response,
    resource_id: UUID,
    body: StatusChange,
    admin: WriteAdmin,
) -> Resource:
    """ACTIVE, DISABLED or RETIRED (final). No tokens are issued for a non-ACTIVE
    resource. Needs ``If-Match``."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            before, after = await service.change_resource_status(conn, resource_id, expected, body)
            await audit(
                conn,
                meta,
                action="api_resource.status_change",
                resource_type=RESOURCE,
                resource_id=resource_id,
                before=_resource_snapshot(before),
                after=_resource_snapshot(after),
                metadata={"reason": body.reason},
            )
    except ApiError as exc:
        await _audit_conflict(request, admin, exc, "api_resource.status_change", resource_id)
        raise
    set_etag(response, after["version"])
    return Resource.model_validate(after)


@router.post("/{resource_id}/scopes", status_code=status.HTTP_201_CREATED)
async def add_scope(
    request: Request, resource_id: UUID, body: ScopeCreate, admin: WriteAdmin
) -> Scope:
    """Add a scope to the resource."""
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            row = await service.add_scope(conn, resource_id, body)
            await audit(
                conn,
                meta,
                action="oauth_scope.create",
                resource_type=SCOPE,
                resource_id=row["id"],
                after=snapshot(row, service.SCOPE_AUDIT_FIELDS),
            )
    except ApiError as exc:
        await _audit_conflict(request, admin, exc, "oauth_scope.create", resource_id)
        raise
    return Scope.model_validate(row)


@router.patch("/{resource_id}/scopes/{scope_id}")
async def update_scope(
    request: Request, resource_id: UUID, scope_id: UUID, body: ScopeUpdate, admin: WriteAdmin
) -> Scope:
    """Change a scope's description or status (ACTIVE, DISABLED, RETIRED)."""
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            before, after = await service.update_scope(conn, resource_id, scope_id, body)
            if after is not before:
                await audit(
                    conn,
                    meta,
                    action="oauth_scope.update",
                    resource_type=SCOPE,
                    resource_id=scope_id,
                    before=snapshot(before, service.SCOPE_AUDIT_FIELDS),
                    after=snapshot(after, service.SCOPE_AUDIT_FIELDS),
                    metadata={"reason": body.reason} if body.reason else None,
                )
    except ApiError as exc:
        await _audit_conflict(request, admin, exc, "oauth_scope.update", resource_id)
        raise
    return Scope.model_validate(after)
