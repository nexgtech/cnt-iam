"""Platform-admin assignments: propose, approve, reject, revoke (ADR-029).

Runs in the platform tenant's transaction (RLS lets it read the people's
platform memberships and Entra identities). The table itself is global. The DDL
enforces no self-grant, no self-approval and proposer != approver; these
functions check the same rules first so callers get clear errors.
"""

from typing import Any, Literal
from uuid import UUID

import psycopg
from psycopg import sql

from app.core.database import Connection
from app.core.errors import ApiError
from app.domains.admins.models import AssignmentProposal

Row = dict[str, Any]

ASSIGNMENT_AUDIT_FIELDS = (
    "principal_id",
    "admin_role",
    "assignment_source",
    "status",
    "granted_by",
    "approved_by",
    "approved_at",
    "expires_at",
    "revoked_at",
    "version",
)

_SELECT = sql.SQL(
    "SELECT a.id, a.principal_id, x.display_name, x.email, x.subject AS entra_oid, "
    "a.admin_role, a.assignment_source, "
    "CASE WHEN a.status = 'ACTIVE' AND a.expires_at IS NOT NULL AND a.expires_at <= now() "
    "     THEN 'EXPIRED' ELSE a.status END AS status, "
    "a.granted_by, a.granted_at, a.approved_by, a.approved_at, a.expires_at, a.revoked_at, "
    "a.created_at, a.updated_at, a.version "
    "FROM central_iam.platform_admin_assignments a "
    "LEFT JOIN central_iam.external_identities x ON x.principal_id = a.principal_id"
)


def _conflict(code: str, detail: str) -> ApiError:
    return ApiError(409, code, detail)


def _not_found() -> ApiError:
    return ApiError(404, "ADMIN_ASSIGNMENT_NOT_FOUND", "The assignment was not found.")


async def get_assignment(
    conn: Connection, assignment_id: UUID, *, for_update: bool = False
) -> Row | None:
    """One assignment with the person's platform identity."""
    return await (
        await conn.execute(
            sql.SQL("{} WHERE a.id = %s{}").format(
                _SELECT, sql.SQL(" FOR UPDATE OF a") if for_update else sql.SQL("")
            ),
            (assignment_id,),
        )
    ).fetchone()


async def list_assignments(
    conn: Connection,
    *,
    status: Literal["PENDING", "ACTIVE", "REJECTED", "REVOKED"] | None,
    principal_id: UUID | None,
) -> list[Row]:
    """All assignments (newest first), optionally filtered."""
    where: list[sql.Composable] = [sql.SQL("true")]
    params: list[Any] = []
    if status is not None:
        where.append(sql.SQL("a.status = %s"))
        params.append(status)
    if principal_id is not None:
        where.append(sql.SQL("a.principal_id = %s"))
        params.append(principal_id)
    return await (
        await conn.execute(
            sql.SQL("{} WHERE {} ORDER BY a.granted_at DESC, a.id").format(
                _SELECT, sql.SQL(" AND ").join(where)
            ),
            params,
        )
    ).fetchall()


async def _check_recipient(conn: Connection, principal_id: UUID) -> None:
    """The recipient is an ACTIVE human with an ACTIVE, unexpired platform membership."""
    row = await (
        await conn.execute(
            "SELECT p.principal_type, p.status AS principal_status, "
            "COALESCE(m.status = 'ACTIVE' AND (m.expires_at IS NULL OR m.expires_at > now()), "
            "false) AS membership_ok "
            "FROM central_iam.principals p "
            "LEFT JOIN central_iam.tenant_memberships m ON m.principal_id = p.id "
            "WHERE p.id = %s FOR SHARE OF p",
            (principal_id,),
        )
    ).fetchone()
    if row is None:
        raise ApiError(404, "PRINCIPAL_NOT_FOUND", "The principal was not found.")
    if row["principal_type"] != "HUMAN" or row["principal_status"] != "ACTIVE":
        raise _conflict(
            "PRINCIPAL_NOT_ELIGIBLE", "Only an ACTIVE human principal can hold an admin role."
        )
    if not row["membership_ok"]:
        raise _conflict(
            "PLATFORM_MEMBERSHIP_REQUIRED",
            "The person needs an ACTIVE membership in the platform tenant first "
            "(add it with the memberships API).",
        )


async def propose(conn: Connection, data: AssignmentProposal, actor: UUID) -> Row:
    """Create a PENDING assignment proposed by ``actor``.

    Raises:
        ApiError: 404/409 for an ineligible recipient, self-proposal or a role
            already held or pending.
    """
    if data.principal_id == actor:
        raise _conflict("SELF_ASSIGNMENT", "You cannot propose a role for yourself.")
    await _check_recipient(conn, data.principal_id)
    try:
        cur = await conn.execute(
            "INSERT INTO central_iam.platform_admin_assignments "
            "(principal_id, admin_role, granted_by, expires_at) VALUES (%s, %s, %s, %s) "
            "RETURNING id",
            (data.principal_id, data.admin_role, actor, data.expires_at),
        )
    except psycopg.errors.UniqueViolation:
        raise _conflict(
            "ADMIN_ROLE_EXISTS",
            "This person already holds or has a pending proposal for this role.",
        ) from None
    new = await cur.fetchone()
    assert new is not None  # noqa: S101 - INSERT ... RETURNING always yields a row
    row = await get_assignment(conn, new["id"])
    assert row is not None  # noqa: S101 - just written
    return row


async def _pending(conn: Connection, assignment_id: UUID, actor: UUID) -> Row:
    row = await get_assignment(conn, assignment_id, for_update=True)
    if row is None:
        raise _not_found()
    if row["status"] != "PENDING":
        raise _conflict("ADMIN_ASSIGNMENT_NOT_PENDING", "Only a PENDING proposal can be decided.")
    if actor in (row["principal_id"], row["granted_by"]):
        raise _conflict(
            "SELF_APPROVAL",
            "A proposal must be decided by someone other than its proposer and recipient.",
        )
    return row


async def approve(conn: Connection, assignment_id: UUID, actor: UUID) -> tuple[Row, Row]:
    """PENDING -> ACTIVE. The approver differs from proposer and recipient."""
    before = await _pending(conn, assignment_id, actor)
    await _check_recipient(conn, before["principal_id"])
    result = await conn.execute(
        "UPDATE central_iam.platform_admin_assignments SET status = 'ACTIVE', approved_by = %s, "
        "approved_at = now() WHERE id = %s AND (expires_at IS NULL OR expires_at > now())",
        (actor, assignment_id),
    )
    if result.rowcount == 0:
        raise _conflict("ADMIN_ASSIGNMENT_EXPIRED", "The proposal's expiry has already passed.")
    after = await get_assignment(conn, assignment_id)
    assert after is not None  # noqa: S101 - row was locked above
    return before, after


async def reject(conn: Connection, assignment_id: UUID, actor: UUID) -> tuple[Row, Row]:
    """PENDING -> REJECTED (decided by someone other than proposer and recipient)."""
    before = await _pending(conn, assignment_id, actor)
    await conn.execute(
        "UPDATE central_iam.platform_admin_assignments SET status = 'REJECTED' WHERE id = %s",
        (assignment_id,),
    )
    after = await get_assignment(conn, assignment_id)
    assert after is not None  # noqa: S101 - row was locked above
    return before, after


async def revoke(conn: Connection, assignment_id: UUID) -> tuple[Row, Row]:
    """ACTIVE or PENDING -> REVOKED. Effective on the next request (online check).

    Refuses to remove the last active holder of a role, so administration can't
    be locked out. All of the role's open assignments are locked in id order
    first, so concurrent revocations serialize instead of deadlocking.
    """
    target = await get_assignment(conn, assignment_id)
    if target is None:
        raise _not_found()
    await conn.execute(
        "SELECT id FROM central_iam.platform_admin_assignments "
        "WHERE admin_role = %s AND (status IN ('ACTIVE', 'PENDING') OR id = %s) "
        "ORDER BY id FOR UPDATE",
        (target["admin_role"], assignment_id),
    )
    before = await get_assignment(conn, assignment_id)  # re-read under the lock
    assert before is not None  # noqa: S101 - rows are never deleted
    if before["status"] not in ("ACTIVE", "PENDING", "EXPIRED"):
        raise _conflict("ADMIN_ASSIGNMENT_NOT_ACTIVE", "The assignment is already closed.")
    if before["status"] == "ACTIVE":
        others = await (
            await conn.execute(
                "SELECT count(*) AS n FROM central_iam.platform_admin_assignments a "
                "JOIN central_iam.principals p ON p.id = a.principal_id "
                "WHERE a.admin_role = %s AND a.id <> %s AND a.status = 'ACTIVE' "
                "AND p.status = 'ACTIVE' AND (a.expires_at IS NULL OR a.expires_at > now())",
                (before["admin_role"], assignment_id),
            )
        ).fetchone()
        if others is None or others["n"] == 0:
            raise _conflict(
                "LAST_ADMIN_ROLE_HOLDER",
                f"This is the last active {before['admin_role']}. Approve a replacement first.",
            )
    await conn.execute(
        "UPDATE central_iam.platform_admin_assignments SET status = 'REVOKED', revoked_at = now() "
        "WHERE id = %s",
        (assignment_id,),
    )
    after = await get_assignment(conn, assignment_id)
    assert after is not None  # noqa: S101 - row was locked above
    return before, after
