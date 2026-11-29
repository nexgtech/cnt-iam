"""Tenant grants (``/iam/api/v1/admin/tenants/{tenant_id}/grants``), step 7.

Which application may call which API resource with which scopes in a tenant
(ADR-023). Reads: any admin role. Writes: PLATFORM_ADMIN (APPLICATION_WRITE,
SDD §13.3). Each request runs in the tenant's RLS scope.
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status

from app.api.admin.common import (
    AuditMeta,
    audit,
    audit_conflict,
    require_if_match,
    set_etag,
    tenant_scope,
)
from app.core.errors import ApiError
from app.domains.grants import service
from app.domains.grants.models import Grant, GrantCreate, GrantScopesReplace, GrantStatusChange
from app.domains.tenants.service import get_tenant
from app.security.admin import AdminPrincipal, Capability, require_admin

router = APIRouter(prefix="/tenants/{tenant_id}/grants", tags=["admin: grants"])

ReadAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.APPLICATION_READ))]
WriteAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.APPLICATION_WRITE))]
GRANT = "application_resource_grant"


def _snap(row: dict[str, object] | None) -> dict[str, object] | None:
    if row is None:
        return None
    out: dict[str, object] = {
        name: (str(row[name]) if row.get(name) is not None else None)
        for name in service.GRANT_AUDIT_FIELDS
        if name != "version"
    }
    out["version"] = row.get("version")
    scopes = row.get("scopes")
    out["approved_scopes"] = (
        sorted(
            s["scope_value"] for s in scopes if isinstance(s, dict) and s["status"] == "APPROVED"
        )
        if isinstance(scopes, list)
        else []
    )
    return out


async def _rejected(
    request: Request, admin: AdminPrincipal, exc: ApiError, tenant_id: UUID, action: str, rid: UUID
) -> None:
    await audit_conflict(
        request,
        admin,
        exc,
        tenant_id=tenant_id,
        action=action,
        resource_type=GRANT,
        resource_id=rid,
    )


@router.get("")
async def list_grants(
    request: Request,
    tenant_id: UUID,
    admin: ReadAdmin,
    application_id: UUID | None = None,
    resource_id: UUID | None = None,
) -> list[Grant]:
    """The tenant's grants, with whether each is effective for token issuance now."""
    async with tenant_scope(request, tenant_id, admin) as conn:
        rows = await service.list_grants(
            conn, application_id=application_id, resource_id=resource_id
        )
    return [Grant.model_validate(r) for r in rows]


@router.get("/{grant_id}")
async def get_grant(
    request: Request, response: Response, tenant_id: UUID, grant_id: UUID, admin: ReadAdmin
) -> Grant:
    """One grant with its scopes, effective state and ETag."""
    async with tenant_scope(request, tenant_id, admin) as conn:
        row = await service.get_grant(conn, grant_id)
    if row is None:
        raise ApiError(404, "GRANT_NOT_FOUND", "The grant was not found.")
    set_etag(response, row["version"])
    return Grant.model_validate(row)


@router.post("")
async def create_grant(
    request: Request, response: Response, tenant_id: UUID, body: GrantCreate, admin: WriteAdmin
) -> Grant:
    """Approve an application's use of an API resource with the given scopes.

    201 for a new grant; 200 when a revoked grant is approved again. Needs ACTIVE
    tenant access and an ACTIVE resource. The acting admin is the approver (dual
    approval, FR-APP-006, arrives with admin_approvals).
    """
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            tenant = await get_tenant(conn, tenant_id)
            assert tenant is not None  # noqa: S101 - tenant context exists
            before, after, (approved, revoked) = await service.create_grant(
                conn, tenant, body, admin.principal_id
            )
            await audit(
                conn,
                meta,
                action="grant.approve",
                resource_type=GRANT,
                resource_id=after["id"],
                before=_snap(before),
                after=_snap(after),
                metadata={"scopes_approved": approved, "scopes_revoked": revoked},
            )
    except ApiError as exc:
        await _rejected(request, admin, exc, tenant_id, "grant.approve", body.application_id)
        raise
    response.status_code = status.HTTP_201_CREATED if before is None else status.HTTP_200_OK
    response.headers["Location"] = f"{request.url.path}/{after['id']}"
    set_etag(response, after["version"])
    return Grant.model_validate(after)


@router.put("/{grant_id}/scopes")
async def replace_grant_scopes(
    request: Request,
    response: Response,
    tenant_id: UUID,
    grant_id: UUID,
    body: GrantScopesReplace,
    admin: WriteAdmin,
) -> Grant:
    """Set the complete approved scope list; scopes left out are revoked. Needs ``If-Match``."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            before, after, (approved, revoked) = await service.replace_scopes(
                conn,
                tenant_id,
                grant_id,
                body,
                expected_version=expected,
                actor=admin.principal_id,
            )
            await audit(
                conn,
                meta,
                action="grant.scopes_replace",
                resource_type=GRANT,
                resource_id=grant_id,
                before=_snap(before),
                after=_snap(after),
                metadata={"scopes_approved": approved, "scopes_revoked": revoked},
            )
    except ApiError as exc:
        await _rejected(request, admin, exc, tenant_id, "grant.scopes_replace", grant_id)
        raise
    set_etag(response, after["version"])
    return Grant.model_validate(after)


@router.post("/{grant_id}/status")
async def change_grant_status(
    request: Request,
    response: Response,
    tenant_id: UUID,
    grant_id: UUID,
    body: GrantStatusChange,
    admin: WriteAdmin,
) -> Grant:
    """Suspend, revoke, or re-approve a suspended grant. Needs ``If-Match``.

    New tokens and refreshes stop at once (issuance re-checks grants); tokens
    already issued last until they expire (at most 5 minutes).
    """
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            tenant = await get_tenant(conn, tenant_id)
            assert tenant is not None  # noqa: S101 - tenant context exists
            before, after = await service.change_status(conn, tenant, grant_id, expected, body)
            await audit(
                conn,
                meta,
                action="grant.status_change",
                resource_type=GRANT,
                resource_id=grant_id,
                before=_snap(before),
                after=_snap(after),
                metadata={"reason": body.reason},
            )
    except ApiError as exc:
        await _rejected(request, admin, exc, tenant_id, "grant.status_change", grant_id)
        raise
    set_etag(response, after["version"])
    return Grant.model_validate(after)
