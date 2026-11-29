"""Audit search (``/iam/api/v1/admin/audit-events``), Sprint 1 step 8.

Every admin role may search (SDD §13.3; needs the ``audit.read`` scope). The
read goes through ``central_iam.search_audit_events`` (ADR-037), which re-checks
the caller and limits the window. Each search is itself audited.
"""

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request

from app.api.admin.common import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, AuditMeta, Page, admin_db, audit
from app.core.errors import ApiError
from app.domains.audit import service
from app.domains.audit.models import DEFAULT_WINDOW, MAX_WINDOW, AuditEvent, Outcome
from app.security.admin import AdminPrincipal, Capability, require_admin

router = APIRouter(prefix="/audit-events", tags=["admin: audit"])

AuditReader = Annotated[AdminPrincipal, Depends(require_admin(Capability.AUDIT_READ))]
Token = Annotated[str | None, Query(max_length=150, pattern=r"^[a-z0-9_.:-]+$")]


@router.get("")
async def search_audit_events(
    request: Request,
    admin: AuditReader,
    start: Annotated[datetime | None, Query(alias="from", description="Default: 24 h ago")] = None,
    end: Annotated[datetime | None, Query(alias="to", description="Default: now")] = None,
    tenant_id: UUID | None = None,
    actor_principal_id: UUID | None = None,
    action: Token = None,
    resource_type: Token = None,
    resource_id: UUID | None = None,
    outcome: Outcome | None = None,
    correlation_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> Page[AuditEvent]:
    """Audit events, newest first, within a window of at most 93 days.

    Filters are exact matches. ``from``/``to`` need a timezone. Pass
    ``next_cursor`` back as ``cursor`` (with the same filters) for the next page.
    """
    now = datetime.now(UTC)
    window_end = end or now
    window_start = start or window_end - DEFAULT_WINDOW
    if window_start.tzinfo is None or window_end.tzinfo is None:
        raise ApiError(422, "INVALID_SEARCH", "from and to must include a timezone offset.")
    if window_end <= window_start or window_end - window_start > MAX_WINDOW:
        raise ApiError(
            422, "INVALID_SEARCH", "to must be after from, and the window at most 93 days."
        )
    criteria = service.AuditFilter(
        start=window_start,
        end=window_end,
        tenant_id=tenant_id,
        actor_principal_id=actor_principal_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        correlation_id=correlation_id,
    )
    async with admin_db(request).platform_transaction(admin.principal_id) as conn:
        rows, next_cursor = await service.search(conn, criteria, limit=limit, cursor=cursor)
        # Reading the audit trail leaves a trail (ADR-037), in the same transaction.
        await audit(
            conn,
            AuditMeta.from_request(request),
            action="audit.search",
            resource_type="audit_events",
            resource_id=None,
            metadata={
                "filters": criteria.as_metadata(),
                "page": "next" if cursor else "first",
                "returned": len(rows),
            },
        )
    return Page[AuditEvent](
        items=[AuditEvent.model_validate(r) for r in rows], next_cursor=next_cursor
    )
