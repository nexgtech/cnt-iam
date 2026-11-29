"""Platform-admin assignments (``/iam/api/v1/admin/platform-admins``), step 9.

ADR-029, SDD §13.3: PLATFORM_ADMIN proposes, a different SECURITY_ADMIN approves
or rejects; SECURITY_ADMIN revokes. Proposing, deciding and revoking are
high-impact (authentication within 15 minutes). Nobody can propose or approve a
role for themselves. Revocation takes effect on the next request, because every
admin request re-checks assignments online.

Requests run in the platform tenant's scope: audit events carry the platform
tenant, and the people's platform identities are visible.
"""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status

from app.api.admin.common import AuditMeta, audit, audit_conflict, snapshot, tenant_scope
from app.core.errors import ApiError
from app.domains.admins import service
from app.domains.admins.models import AdminAssignment, AssignmentDecision, AssignmentProposal
from app.security.admin import AdminPrincipal, Capability, require_admin

router = APIRouter(prefix="/platform-admins", tags=["admin: platform admins"])

Reader = Annotated[AdminPrincipal, Depends(require_admin(Capability.ADMIN_ASSIGNMENT_READ))]
Proposer = Annotated[AdminPrincipal, Depends(require_admin(Capability.ADMIN_ASSIGNMENT_PROPOSE))]
Approver = Annotated[AdminPrincipal, Depends(require_admin(Capability.ADMIN_ASSIGNMENT_APPROVE))]
RESOURCE = "platform_admin_assignment"


@router.get("")
async def list_platform_admins(
    request: Request,
    admin: Reader,
    assignment_status: Annotated[
        Literal["PENDING", "ACTIVE", "REJECTED", "REVOKED"] | None, Query(alias="status")
    ] = None,
    principal_id: UUID | None = None,
) -> list[AdminAssignment]:
    """Assignments, newest first, with each person's platform display name, email and Entra oid."""
    async with tenant_scope(request, admin.platform_tenant_id, admin) as conn:
        rows = await service.list_assignments(
            conn, status=assignment_status, principal_id=principal_id
        )
    return [AdminAssignment.model_validate(r) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
async def propose_platform_admin(
    request: Request, body: AssignmentProposal, admin: Proposer
) -> AdminAssignment:
    """Propose a role (``PENDING``) for an ACTIVE platform-tenant member."""
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, admin.platform_tenant_id, admin) as conn:
            row = await service.propose(conn, body, admin.principal_id)
            await audit(
                conn,
                meta,
                action="platform_admin.propose",
                resource_type=RESOURCE,
                resource_id=row["id"],
                after=snapshot(row, service.ASSIGNMENT_AUDIT_FIELDS),
                metadata={"reason": body.reason},
            )
    except ApiError as exc:
        await audit_conflict(
            request,
            admin,
            exc,
            tenant_id=admin.platform_tenant_id,
            action="platform_admin.propose",
            resource_type="principal",
            resource_id=body.principal_id,
        )
        raise
    return AdminAssignment.model_validate(row)


async def _decide(
    request: Request,
    admin: AdminPrincipal,
    assignment_id: UUID,
    body: AssignmentDecision,
    action: Literal["approve", "reject", "revoke"],
) -> AdminAssignment:
    meta = AuditMeta.from_request(request)
    operation = {"approve": service.approve, "reject": service.reject}
    try:
        async with tenant_scope(request, admin.platform_tenant_id, admin) as conn:
            if action == "revoke":
                before, after = await service.revoke(conn, assignment_id)
            else:
                before, after = await operation[action](conn, assignment_id, admin.principal_id)
            await audit(
                conn,
                meta,
                action=f"platform_admin.{action}",
                resource_type=RESOURCE,
                resource_id=assignment_id,
                before=snapshot(before, service.ASSIGNMENT_AUDIT_FIELDS),
                after=snapshot(after, service.ASSIGNMENT_AUDIT_FIELDS),
                metadata={"reason": body.reason},
            )
    except ApiError as exc:
        await audit_conflict(
            request,
            admin,
            exc,
            tenant_id=admin.platform_tenant_id,
            action=f"platform_admin.{action}",
            resource_type=RESOURCE,
            resource_id=assignment_id,
        )
        raise
    return AdminAssignment.model_validate(after)


@router.post("/{assignment_id}/approve")
async def approve_platform_admin(
    request: Request, assignment_id: UUID, body: AssignmentDecision, admin: Approver
) -> AdminAssignment:
    """Approve a proposal. The approver must be neither its proposer nor its recipient."""
    return await _decide(request, admin, assignment_id, body, "approve")


@router.post("/{assignment_id}/reject")
async def reject_platform_admin(
    request: Request, assignment_id: UUID, body: AssignmentDecision, admin: Approver
) -> AdminAssignment:
    """Reject a proposal (same separation rule as approving)."""
    return await _decide(request, admin, assignment_id, body, "reject")


@router.post("/{assignment_id}/revoke")
async def revoke_platform_admin(
    request: Request, assignment_id: UUID, body: AssignmentDecision, admin: Approver
) -> AdminAssignment:
    """Revoke an active or pending assignment. Refused for the last active holder of a role."""
    return await _decide(request, admin, assignment_id, body, "revoke")
