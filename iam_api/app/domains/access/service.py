"""Tenant application access and user assignments (ADR-007, ADR-030, DDD §6, §9).

Every function runs in a tenant-scoped transaction (RLS confines access and
assignment rows to the tenant in context). Rows are never deleted: lifecycle is
status. Ending access, or narrowing it with assignments, runs the revocation
workflow for the affected application sessions in the same transaction.
"""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import psycopg
from psycopg import sql

from app.core.database import Connection
from app.core.errors import ApiError, precondition_failed
from app.core.pagination import decode_cursor, encode_cursor
from app.domains.access.models import (
    ACCESS_ENDING_STATUSES,
    ACCESS_TRANSITIONS,
    AccessGrant,
    AccessStatus,
    AccessUpdate,
)
from app.domains.sessions.revocation import (
    ApplicationRevocationCounts,
    revoke_application_sessions,
)

Row = dict[str, Any]

ACCESS_AUDIT_FIELDS = (
    "application_id",
    "status",
    "assignment_required",
    "granted_at",
    "granted_by",
    "approved_by",
    "expires_at",
    "revoked_at",
    "revocation_reason",
    "version",
)
ASSIGNMENT_AUDIT_FIELDS = ("application_id", "membership_id", "status", "revoked_at", "version")

# Effective status: an ACTIVE row past its expiry is reported (and treated) as EXPIRED.
_ACCESS_SELECT = sql.SQL(
    "SELECT ta.id, ta.tenant_id, ta.application_id, a.client_id, a.name AS application_name, "
    "a.application_type, a.status AS application_status, "
    "CASE WHEN ta.status = 'ACTIVE' AND ta.expires_at IS NOT NULL AND ta.expires_at <= now() "
    "     THEN 'EXPIRED' ELSE ta.status END AS status, "
    "ta.assignment_required, ta.granted_at, ta.granted_by, ta.approved_by, ta.expires_at, "
    "ta.revoked_at, ta.revocation_reason, ta.created_at, ta.updated_at, ta.version "
    "FROM central_iam.application_tenant_access ta "
    "JOIN central_iam.applications a ON a.id = ta.application_id"
)
_ASSIGNMENT_COLUMNS = sql.SQL(
    "id, tenant_id, application_id, membership_id, status, assigned_by, revoked_at, "
    "created_at, updated_at, version"
)
_GRANTABLE_TENANT_STATUSES = ("PROVISIONING", "ACTIVE")


def _access_not_found() -> ApiError:
    return ApiError(
        404, "TENANT_APPLICATION_NOT_FOUND", "The application has no access record in this tenant."
    )


def _conflict(code: str, detail: str) -> ApiError:
    return ApiError(409, code, detail)


# ---------------------------------------------------------------- access reads


async def get_access(
    conn: Connection, application_id: UUID, *, for_update: bool = False
) -> Row | None:
    """The tenant-in-context's access to one application."""
    query = sql.SQL("{} WHERE ta.application_id = %s{}").format(
        _ACCESS_SELECT, sql.SQL(" FOR UPDATE OF ta") if for_update else sql.SQL("")
    )
    return await (await conn.execute(query, (application_id,))).fetchone()


async def list_access(conn: Connection) -> list[Row]:
    """Every application with an access record in the tenant in context."""
    return await (
        await conn.execute(sql.SQL("{} ORDER BY a.name, ta.id").format(_ACCESS_SELECT))
    ).fetchall()


# ---------------------------------------------------------------- grant / update


async def _application(conn: Connection, application_id: UUID) -> Row:
    app = await (
        await conn.execute(
            "SELECT id, status, application_type, service_tenant_id "
            "FROM central_iam.applications WHERE id = %s FOR SHARE",
            (application_id,),
        )
    ).fetchone()
    if app is None:
        raise ApiError(404, "APPLICATION_NOT_FOUND", "The application was not found.")
    return app


async def _check_grantable(conn: Connection, tenant: Row, application_id: UUID) -> None:
    """Rules for making access ACTIVE, whether by PUT (grant) or PATCH (reactivate)."""
    if tenant["status"] not in _GRANTABLE_TENANT_STATUSES:
        raise _conflict(
            "TENANT_NOT_AVAILABLE", "Access can only be granted in a PROVISIONING or ACTIVE tenant."
        )
    app = await _application(conn, application_id)
    if app["status"] == "RETIRED":
        raise _conflict("APPLICATION_RETIRED", "A retired application cannot be granted access.")
    if app["service_tenant_id"] is not None and app["service_tenant_id"] != tenant["id"]:
        raise _conflict(
            "SERVICE_TENANT_MISMATCH",
            "A SERVICE application can only have access in its bound tenant (ADR-026).",
        )


async def grant_access(
    conn: Connection,
    tenant: Row,
    application_id: UUID,
    data: AccessGrant,
    *,
    actor: UUID,
    expected_version: int | None,
) -> tuple[Row | None, Row]:
    """Grant (or re-grant) access: the row becomes ACTIVE.

    Creates the row if absent. An existing row needs ``expected_version``
    (``If-Match``). The acting administrator is recorded as grantor and approver
    (dual approval is not configured yet: FR-APP-006).

    Returns:
        (before, or None if the row was created; after).

    Raises:
        ApiError: 404; 409 if the tenant or application can't take access, a
            SERVICE app's other tenant, or an already-active grant; 412/428.
    """
    await _check_grantable(conn, tenant, application_id)

    before = await get_access(conn, application_id, for_update=True)
    if before is None:
        try:
            await conn.execute(
                "INSERT INTO central_iam.application_tenant_access (tenant_id, application_id, "
                "status, assignment_required, granted_at, granted_by, approved_by, expires_at) "
                "VALUES (%s, %s, 'ACTIVE', %s, now(), %s, %s, %s)",
                (
                    tenant["id"],
                    application_id,
                    data.assignment_required,
                    actor,
                    actor,
                    data.expires_at,
                ),
            )
        except psycopg.errors.UniqueViolation:
            raise _conflict(
                "ACCESS_ALREADY_GRANTED", "Access was granted by a concurrent request."
            ) from None
    else:
        if expected_version is None:
            raise ApiError(
                428,
                "PRECONDITION_REQUIRED",
                'Re-granting existing access requires If-Match with its ETag, e.g. If-Match: "3".',
            )
        if before["version"] != expected_version:
            raise precondition_failed()
        if before["status"] in (AccessStatus.ACTIVE, AccessStatus.SUSPENDED):
            raise _conflict(
                "ACCESS_ALREADY_GRANTED",
                "Access is already granted. Use PATCH to change it or reactivate it.",
            )
        await conn.execute(
            "UPDATE central_iam.application_tenant_access SET status = 'ACTIVE', "
            "assignment_required = %s, granted_at = now(), granted_by = %s, approved_by = %s, "
            "expires_at = %s, revoked_at = NULL, revocation_reason = NULL "
            "WHERE id = %s",
            (data.assignment_required, actor, actor, data.expires_at, before["id"]),
        )
    after = await get_access(conn, application_id)
    assert after is not None  # noqa: S101 - just written
    return before, after


async def update_access(
    conn: Connection,
    tenant: Row,
    application_id: UUID,
    expected_version: int,
    data: AccessUpdate,
) -> tuple[Row, Row, ApplicationRevocationCounts]:
    """Change status, assignment requirement or expiry, with optimistic concurrency.

    Leaving ACTIVE (SUSPENDED, REVOKED) ends the application's sessions in the
    tenant. Turning ``assignment_required`` on while ACTIVE ends the sessions of
    members who have no active assignment.
    """
    before = await get_access(conn, application_id, for_update=True)
    if before is None:
        raise _access_not_found()
    if before["version"] != expected_version:
        raise precondition_failed()
    current = AccessStatus(before["status"])
    fields = data.model_fields_set
    target = data.status if "status" in fields and data.status is not None else current
    if target is not current and target not in ACCESS_TRANSITIONS[current]:
        hint = " Use PUT to grant it again." if target is AccessStatus.ACTIVE else ""
        raise _conflict(
            "INVALID_ACCESS_TRANSITION",
            f"Access cannot move from {current.value} to {target.value}.{hint}",
        )
    if current is AccessStatus.REVOKED:
        raise _conflict(
            "ACCESS_REVOKED", "Revoked access cannot be changed; use PUT to grant it again."
        )
    if target is AccessStatus.ACTIVE and current is not AccessStatus.ACTIVE:
        await _check_grantable(conn, tenant, application_id)
    tenant_id: UUID = tenant["id"]

    changes: dict[str, Any] = {}
    if target is not current:
        changes["status"] = target.value
        if target is AccessStatus.REVOKED:
            changes["revoked_at"] = datetime.now(UTC)
            changes["revocation_reason"] = data.reason
    if "assignment_required" in fields:
        changes["assignment_required"] = data.assignment_required
    if "expires_at" in fields:
        changes["expires_at"] = data.expires_at
    if changes:
        assignments = sql.SQL(", ").join(
            sql.SQL("{} = %s").format(sql.Identifier(name)) for name in changes
        )
        await conn.execute(
            sql.SQL("UPDATE central_iam.application_tenant_access SET {} WHERE id = %s").format(
                assignments
            ),
            [*changes.values(), before["id"]],
        )
    after = await get_access(conn, application_id)
    assert after is not None  # noqa: S101 - row was locked above

    counts = ApplicationRevocationCounts()
    if current is AccessStatus.ACTIVE and target in ACCESS_ENDING_STATUSES:
        counts = await revoke_application_sessions(
            conn,
            tenant_id=tenant_id,
            application_id=application_id,
            reason=f"tenant_access_{target.value.lower()}",
        )
    elif (
        target is AccessStatus.ACTIVE
        and data.assignment_required
        and not before["assignment_required"]
    ):
        counts = await revoke_application_sessions(
            conn,
            tenant_id=tenant_id,
            application_id=application_id,
            reason="assignment_required",
            unassigned_only=True,
        )
    return before, after, counts


# ---------------------------------------------------------------- assignments


async def _assignment(conn: Connection, application_id: UUID, membership_id: UUID) -> Row | None:
    return await (
        await conn.execute(
            sql.SQL(
                "SELECT {} FROM central_iam.application_user_assignments "
                "WHERE application_id = %s AND membership_id = %s FOR UPDATE"
            ).format(_ASSIGNMENT_COLUMNS),
            (application_id, membership_id),
        )
    ).fetchone()


async def list_assignments(
    conn: Connection, application_id: UUID, *, limit: int, cursor: str | None, active_only: bool
) -> tuple[list[Row], str | None]:
    """Keyset-paginated assignments of one application in the tenant in context."""
    where: list[sql.Composable] = [sql.SQL("application_id = %s")]
    params: list[Any] = [application_id]
    if active_only:
        where.append(sql.SQL("status = 'ACTIVE'"))
    if cursor is not None:
        value, last_id = decode_cursor(cursor)
        where.append(sql.SQL("(created_at, id) > (%s::timestamptz, %s)"))
        params.extend([value, last_id])
    params.append(limit + 1)
    rows = await (
        await conn.execute(
            sql.SQL(
                "SELECT {} FROM central_iam.application_user_assignments WHERE {} "
                "ORDER BY created_at, id LIMIT %s"
            ).format(_ASSIGNMENT_COLUMNS, sql.SQL(" AND ").join(where)),
            params,
        )
    ).fetchall()
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = encode_cursor(rows[-1]["created_at"], rows[-1]["id"])
    return rows, next_cursor


async def assign(
    conn: Connection, tenant_id: UUID, application_id: UUID, membership_id: UUID, actor: UUID
) -> tuple[Row | None, Row, bool]:
    """Assign a member to the application (idempotent).

    Returns:
        (before, after, changed). ``changed`` is False when it was already active.

    Raises:
        ApiError: 404 for unknown access or membership; 409 for SERVICE apps,
            revoked access, or a membership that is not ACTIVE.
    """
    access = await get_access(conn, application_id, for_update=True)
    if access is None:
        raise _access_not_found()
    if access["application_type"] == "SERVICE":
        raise _conflict("ASSIGNMENT_NOT_APPLICABLE", "SERVICE applications do not sign users in.")
    if access["status"] == AccessStatus.REVOKED:
        raise _conflict("ACCESS_REVOKED", "Grant the application access before assigning members.")
    member = await (
        await conn.execute(
            "SELECT CASE WHEN status = 'ACTIVE' AND expires_at IS NOT NULL "
            "AND expires_at <= now() THEN 'EXPIRED' ELSE status END AS status, membership_type "
            "FROM central_iam.tenant_memberships WHERE id = %s FOR SHARE",
            (membership_id,),
        )
    ).fetchone()
    if member is None:  # RLS: a membership of another tenant is simply not visible
        raise ApiError(404, "MEMBERSHIP_NOT_FOUND", "The membership was not found.")
    if member["membership_type"] == "SERVICE":
        raise _conflict("ASSIGNMENT_NOT_APPLICABLE", "Service memberships cannot be assigned.")
    if member["status"] != "ACTIVE":
        raise _conflict(
            "MEMBERSHIP_NOT_ACTIVE", "Only ACTIVE, unexpired memberships can be assigned."
        )

    before = await _assignment(conn, application_id, membership_id)
    if before is not None and before["status"] == "ACTIVE":
        return before, before, False
    if before is None:
        try:
            cur = await conn.execute(
                sql.SQL(
                    "INSERT INTO central_iam.application_user_assignments "
                    "(tenant_id, application_id, membership_id, assigned_by) "
                    "VALUES (%s, %s, %s, %s) RETURNING {}"
                ).format(_ASSIGNMENT_COLUMNS),
                (tenant_id, application_id, membership_id, actor),
            )
        except psycopg.errors.UniqueViolation:
            raise _conflict(
                "ASSIGNMENT_CONFLICT", "The member was assigned by a concurrent request."
            ) from None
    else:
        cur = await conn.execute(
            sql.SQL(
                "UPDATE central_iam.application_user_assignments SET status = 'ACTIVE', "
                "revoked_at = NULL, assigned_by = %s WHERE id = %s RETURNING {}"
            ).format(_ASSIGNMENT_COLUMNS),
            (actor, before["id"]),
        )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - just written
    return before, after, True


async def unassign(
    conn: Connection, tenant_id: UUID, application_id: UUID, membership_id: UUID
) -> tuple[Row, Row, ApplicationRevocationCounts]:
    """Revoke a member's assignment (the row is kept).

    If the access requires assignment, the member's sessions of this
    application end now (DDD §9 revocation workflow).
    """
    access = await get_access(conn, application_id, for_update=True)
    if access is None:
        raise _access_not_found()
    before = await _assignment(conn, application_id, membership_id)
    if before is None or before["status"] != "ACTIVE":
        raise ApiError(404, "ASSIGNMENT_NOT_FOUND", "The member has no active assignment.")
    cur = await conn.execute(
        sql.SQL(
            "UPDATE central_iam.application_user_assignments SET status = 'REVOKED', "
            "revoked_at = now() WHERE id = %s RETURNING {}"
        ).format(_ASSIGNMENT_COLUMNS),
        (before["id"],),
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    counts = ApplicationRevocationCounts()
    if access["assignment_required"]:
        counts = await revoke_application_sessions(
            conn,
            tenant_id=tenant_id,
            application_id=application_id,
            reason="assignment_revoked",
            membership_id=membership_id,
        )
    return before, after, counts
