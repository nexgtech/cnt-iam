"""Audit search through ``central_iam.search_audit_events`` (ADR-037).

The runtime role cannot read event tables; this function, owned by the audit
reader, is the only read path. It re-checks that the actor is an active platform
administrator and enforces the time window and page size.
"""

from dataclasses import dataclass, fields
from datetime import datetime
from typing import Any
from uuid import UUID

import psycopg

from app.core.database import Connection
from app.core.errors import ApiError
from app.core.pagination import decode_cursor, encode_cursor

Row = dict[str, Any]


@dataclass(frozen=True, slots=True)
class AuditFilter:
    """Search criteria. Every field is an exact match; the window is [start, end)."""

    start: datetime
    end: datetime
    tenant_id: UUID | None = None
    actor_principal_id: UUID | None = None
    action: str | None = None
    resource_type: str | None = None
    resource_id: UUID | None = None
    outcome: str | None = None
    correlation_id: UUID | None = None

    def as_metadata(self) -> dict[str, str]:
        """The filters, for the ``audit.search`` event."""
        values = ((f.name, getattr(self, f.name)) for f in fields(self))
        return {
            name: (value.isoformat() if isinstance(value, datetime) else str(value))
            for name, value in values
            if value is not None
        }


def _cursor_position(cursor: str | None) -> tuple[datetime | None, UUID | None]:
    if cursor is None:
        return None, None
    value, last_id = decode_cursor(cursor)
    try:
        return datetime.fromisoformat(str(value)), last_id
    except ValueError:
        raise ApiError(400, "INVALID_CURSOR", "The pagination cursor is not valid.") from None


async def search(
    conn: Connection, criteria: AuditFilter, *, limit: int, cursor: str | None
) -> tuple[list[Row], str | None]:
    """Newest-first page of audit events.

    Raises:
        ApiError: 400 for a bad cursor, 403 if the database guard refuses the
            actor, 422 if it refuses the window or page size.
    """
    after_at, after_id = _cursor_position(cursor)
    try:
        rows = await (
            await conn.execute(
                "SELECT * FROM central_iam.search_audit_events("
                "p_from => %s, p_to => %s, p_limit => %s, p_tenant_id => %s, "
                "p_actor_principal_id => %s, p_action => %s, p_resource_type => %s, "
                "p_resource_id => %s, p_outcome => %s, p_correlation_id => %s, "
                "p_after_occurred_at => %s, p_after_id => %s)",
                (
                    criteria.start,
                    criteria.end,
                    limit + 1,
                    criteria.tenant_id,
                    criteria.actor_principal_id,
                    criteria.action,
                    criteria.resource_type,
                    criteria.resource_id,
                    criteria.outcome,
                    criteria.correlation_id,
                    after_at,
                    after_id,
                ),
            )
        ).fetchall()
    except psycopg.errors.InsufficientPrivilege:
        raise ApiError(403, "FORBIDDEN", "You are not allowed to perform this action.") from None
    except psycopg.errors.InvalidParameterValue:
        raise ApiError(
            422, "INVALID_SEARCH", "The time window (at most 93 days) or page size is not valid."
        ) from None
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = encode_cursor(rows[-1]["occurred_at"], rows[-1]["id"])
    return rows, next_cursor
