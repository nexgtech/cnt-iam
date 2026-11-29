"""Shared conventions for admin endpoints (Blueprint §9.4-9.5).

* Pagination: opaque keyset cursors over an allowlisted sort column plus ``id``.
* Concurrency: ``ETag: "<version>"`` on reads; ``If-Match`` required on updates
  (missing -> 428, stale -> 412, per RFC 9110).
* Audit: every mutation writes ``record_audit_event`` in its own transaction;
  business-rule rejections are audited as FAILURE in a separate transaction.
"""

import logging
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

import psycopg
from fastapi import Request, Response, status
from psycopg.types.json import Jsonb
from pydantic import BaseModel

from app.core.database import Connection, Database
from app.core.errors import ApiError, precondition_failed
from app.core.pagination import decode_cursor, encode_cursor
from app.core.request_context import current_correlation_id
from app.security.admin import AdminPrincipal

logger = logging.getLogger(__name__)

DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 100
SortOrder = Literal["asc", "desc"]


class Page[T](BaseModel):
    """One page of results; pass ``next_cursor`` back as ``?cursor=`` for the next page."""

    items: list[T]
    next_cursor: str | None


# ---------------------------------------------------------------- concurrency


def etag(version: int) -> str:
    """Strong ETag carrying the row's optimistic-concurrency version."""
    return f'"{version}"'


def set_etag(response: Response, version: int) -> None:
    """Attach the ETag header."""
    response.headers["ETag"] = etag(version)


def require_if_match(request: Request) -> int:
    """Parse ``If-Match: "<version>"``.

    Raises:
        ApiError: 428 if the header is missing, 400 if it is malformed.
    """
    header = request.headers.get("if-match")
    if header is None:
        raise ApiError(
            428,
            "PRECONDITION_REQUIRED",
            'Updates require an If-Match header with the current ETag, e.g. If-Match: "3".',
        )
    value = header.strip()
    if value.startswith("W/"):
        value = value[2:]
    value = value.strip('"')
    if not value.isdigit():
        raise ApiError(400, "INVALID_IF_MATCH", 'If-Match must be a version ETag such as "3".')
    return int(value)


def not_found(resource: str) -> ApiError:
    """Uniform 404 for an unknown (or out-of-tenant) resource."""
    return ApiError(404, f"{resource.upper()}_NOT_FOUND", f"The {resource} was not found.")


# ---------------------------------------------------------------- audit


@dataclass(frozen=True, slots=True)
class AuditMeta:
    """Request metadata recorded with every audit event."""

    correlation_id: UUID | None
    source_ip: str | None
    user_agent: str | None

    @classmethod
    def from_request(cls, request: Request) -> "AuditMeta":
        """Capture request metadata (never headers that carry credentials)."""
        raw = current_correlation_id()
        return cls(
            correlation_id=UUID(raw) if raw else None,
            source_ip=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )


def snapshot(row: Mapping[str, Any] | None, fields: Sequence[str]) -> dict[str, Any] | None:
    """Allowlisted, JSON-safe copy of a row for before/after audit state."""
    if row is None:
        return None
    out: dict[str, Any] = {}
    for name in fields:
        value = row.get(name)
        out[name] = (
            value.isoformat()
            if isinstance(value, datetime)
            else (str(value) if isinstance(value, UUID) else value)
        )
    return out


async def audit(
    conn: Connection,
    meta: AuditMeta,
    *,
    action: str,
    resource_type: str,
    resource_id: UUID | None,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    outcome: Literal["SUCCESS", "FAILURE", "DENIED"] = "SUCCESS",
    metadata: dict[str, Any] | None = None,
) -> None:
    """Write an audit event in the caller's transaction (actor/tenant from context)."""
    await conn.execute(
        "SELECT central_iam.record_audit_event("
        "p_actor_type => 'PLATFORM_ADMIN', p_action => %s, p_resource_type => %s, "
        "p_resource_id => %s, p_outcome => %s, p_before_state => %s, p_after_state => %s, "
        "p_event_metadata => %s, p_correlation_id => %s, p_source_ip => %s::inet, "
        "p_user_agent => %s)",
        (
            action,
            resource_type,
            resource_id,
            outcome,
            Jsonb(before) if before is not None else None,
            Jsonb(after) if after is not None else None,
            Jsonb(metadata or {}),
            meta.correlation_id,
            meta.source_ip,
            meta.user_agent,
        ),
    )


async def audit_rejection(
    database: Database,
    admin: AdminPrincipal,
    meta: AuditMeta,
    *,
    tenant_id: UUID | None,
    action: str,
    resource_type: str,
    resource_id: UUID,
    reason: str,
) -> None:
    """Record a rejected administrative action (the main transaction rolled back).

    Never raises: failing to audit a rejection must not mask the original error.
    """
    try:
        transaction = (
            database.tenant_transaction(tenant_id, admin.principal_id)
            if tenant_id is not None
            else database.platform_transaction(admin.principal_id)
        )
        async with transaction as conn:
            await audit(
                conn,
                meta,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                outcome="FAILURE",
                metadata={"reason": reason},
            )
    except Exception:
        logger.exception("failed to audit rejected admin action", extra={"action": action})


stale_version = precondition_failed
__all__ = ["decode_cursor", "encode_cursor", "stale_version"]


# ---------------------------------------------------------------- request helpers


def admin_db(request: Request) -> Database:
    """The application's database."""
    database: Database = request.app.state.database
    return database


@asynccontextmanager
async def tenant_scope(
    request: Request, tenant_id: UUID, admin: AdminPrincipal
) -> AsyncIterator[Connection]:
    """Transaction scoped to one tenant, with the admin as actor. Unknown tenant -> 404.

    Platform admins are authorized for every tenant (ADR-029), so ``tenant_id``
    selects the target rather than proving authority; RLS still confines the
    transaction to that one tenant.
    """
    try:
        async with admin_db(request).tenant_transaction(tenant_id, admin.principal_id) as conn:
            yield conn
    except psycopg.errors.NoDataFound:
        raise not_found("tenant") from None


async def audit_conflict(
    request: Request,
    admin: AdminPrincipal,
    exc: ApiError,
    *,
    tenant_id: UUID | None,
    action: str,
    resource_type: str,
    resource_id: UUID,
) -> None:
    """Record a business-rule rejection (409). Validation and auth errors are not audited."""
    if exc.status == status.HTTP_409_CONFLICT:
        await audit_rejection(
            admin_db(request),
            admin,
            AuditMeta.from_request(request),
            tenant_id=tenant_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            reason=exc.code,
        )
