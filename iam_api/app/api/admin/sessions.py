"""Session search and revocation (``/iam/api/v1/admin/tenants/{tenant_id}/sessions``), step 11.

SDD §13.3: SECURITY_ADMIN revokes (high-impact), SECURITY_ADMIN and AUDITOR
read. Runs in the tenant's RLS scope. Revocation uses the shared workflow
(DDD §9): SSO sessions, their application sessions, refresh-token families and
tokens are revoked and back-channel logout is queued, in one transaction.
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request

from app.api.admin.common import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    AuditMeta,
    Page,
    audit,
    tenant_scope,
)
from app.core.errors import ApiError
from app.domains.sessions.models import (
    SessionRevoke,
    SessionRevokeResult,
    SessionStatus,
    SsoSession,
)
from app.domains.sessions.revocation import revoke_sessions
from app.domains.sessions.search import search_sessions, session_exists
from app.security.admin import AdminPrincipal, Capability, require_admin

router = APIRouter(prefix="/tenants/{tenant_id}/sessions", tags=["admin: sessions"])

Reader = Annotated[AdminPrincipal, Depends(require_admin(Capability.SESSION_READ))]
Revoker = Annotated[AdminPrincipal, Depends(require_admin(Capability.SESSION_REVOKE))]


@router.get("")
async def list_sessions(
    request: Request,
    tenant_id: UUID,
    admin: Reader,
    principal_id: UUID | None = None,
    session_status: Annotated[SessionStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> Page[SsoSession]:
    """SSO sessions in the tenant, newest first, with the applications signed in under each."""
    async with tenant_scope(request, tenant_id, admin) as conn:
        rows, next_cursor = await search_sessions(
            conn, principal_id=principal_id, status=session_status, limit=limit, cursor=cursor
        )
    return Page[SsoSession](
        items=[SsoSession.model_validate(r) for r in rows], next_cursor=next_cursor
    )


@router.post("/revoke")
async def revoke(
    request: Request, tenant_id: UUID, body: SessionRevoke, admin: Revoker
) -> SessionRevokeResult:
    """Revoke one SSO session, all of one person's, or every session in the tenant.

    Their applications get back-channel logout; refresh tokens stop at once;
    access tokens already issued expire within 5 minutes (ADR-031).
    """
    meta = AuditMeta.from_request(request)
    async with tenant_scope(request, tenant_id, admin) as conn:
        if body.sso_session_id is not None and not await session_exists(conn, body.sso_session_id):
            raise ApiError(404, "SESSION_NOT_FOUND", "The session was not found in this tenant.")
        counts = await revoke_sessions(
            conn,
            tenant_id=tenant_id,
            reason=f"admin_{body.scope}_revocation",
            principal_id=body.principal_id,
            sso_session_id=body.sso_session_id,
        )
        await audit(
            conn,
            meta,
            action=f"session.revoke_{body.scope}",
            resource_type="sso_session" if body.scope == "session" else "tenant",
            resource_id=body.sso_session_id or tenant_id,
            metadata={
                "reason": body.reason,
                "principal_id": str(body.principal_id) if body.principal_id else None,
                **counts.as_metadata(),
            },
        )
    return SessionRevokeResult(
        scope=body.scope,
        revoked_sso_sessions=counts.sso_sessions,
        revoked_refresh_token_families=counts.refresh_token_families,
        revoked_refresh_tokens=counts.refresh_tokens,
        queued_logout_notifications=counts.logout_notifications,
    )
