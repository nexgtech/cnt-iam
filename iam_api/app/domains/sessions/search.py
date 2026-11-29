"""SSO session search in the tenant in context (RLS). Never returns cookie digests."""

from typing import Any
from uuid import UUID

from psycopg import sql

from app.core.database import Connection
from app.core.pagination import decode_cursor, encode_cursor

Row = dict[str, Any]

_EFFECTIVE = (
    "CASE WHEN s.status = 'ACTIVE' "
    "AND (s.idle_expires_at <= now() OR s.absolute_expires_at <= now()) "
    "THEN 'EXPIRED' ELSE s.status END"
)
_SELECT = sql.SQL(
    "SELECT s.id, s.sid, s.principal_id, s.membership_id, x.display_name, x.email, "
    "s.identity_provider_id, " + _EFFECTIVE + " AS status, s.assurance_level, s.authenticated_at, "
    "s.auth_time, s.last_seen_at, s.idle_expires_at, s.absolute_expires_at, s.revoked_at, "
    "s.revocation_reason "
    "FROM central_iam.sso_sessions s "
    "LEFT JOIN central_iam.external_identities x ON x.principal_id = s.principal_id"
)


async def search_sessions(
    conn: Connection,
    *,
    principal_id: UUID | None,
    status: str | None,
    limit: int,
    cursor: str | None,
) -> tuple[list[Row], str | None]:
    """Newest-first SSO sessions with their application sessions (keyset paging)."""
    where: list[sql.Composable] = [sql.SQL("true")]
    params: list[Any] = []
    if principal_id is not None:
        where.append(sql.SQL("s.principal_id = %s"))
        params.append(principal_id)
    if status is not None:
        where.append(sql.SQL(_EFFECTIVE + " = %s"))
        params.append(status)
    if cursor is not None:
        value, last_id = decode_cursor(cursor)
        where.append(sql.SQL("(s.authenticated_at, s.id) < (%s::timestamptz, %s)"))
        params.extend([value, last_id])
    params.append(limit + 1)
    rows = await (
        await conn.execute(
            sql.SQL("{} WHERE {} ORDER BY s.authenticated_at DESC, s.id DESC LIMIT %s").format(
                _SELECT, sql.SQL(" AND ").join(where)
            ),
            params,
        )
    ).fetchall()
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = encode_cursor(rows[-1]["authenticated_at"], rows[-1]["id"])
    apps = await (
        await conn.execute(
            "SELECT a.sso_session_id, a.id AS application_session_id, a.application_id, "
            "p.client_id, p.name AS application_name, "
            "CASE WHEN a.status = 'ACTIVE' AND a.expires_at <= now() THEN 'EXPIRED' "
            "ELSE a.status END AS status, a.expires_at "
            "FROM central_iam.application_sessions a "
            "JOIN central_iam.applications p ON p.id = a.application_id "
            "WHERE a.sso_session_id = ANY(%s) ORDER BY p.name",
            ([r["id"] for r in rows],),
        )
    ).fetchall()
    for row in rows:
        row["applications"] = [a for a in apps if a["sso_session_id"] == row["id"]]
    return rows, next_cursor


async def session_exists(conn: Connection, sso_session_id: UUID) -> bool:
    """Whether the SSO session belongs to the tenant in context."""
    row = await (
        await conn.execute(
            "SELECT EXISTS (SELECT 1 FROM central_iam.sso_sessions WHERE id = %s) AS ok",
            (sso_session_id,),
        )
    ).fetchone()
    return bool(row and row["ok"])
