"""Tenant application/resource/scope grants (ADR-023, DDD §6).

Runs in a tenant-scoped transaction: RLS confines grant rows to the tenant in
context; applications, resources and scopes are global and readable. Rows are
never deleted. Token issuance re-checks grants on every issue and refresh
(SDD §3.2), so removing a grant needs no session sweep.
"""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import psycopg
from psycopg import sql

from app.core.database import Connection
from app.core.errors import ApiError, precondition_failed
from app.domains.grants.models import (
    GRANT_TRANSITIONS,
    GrantCreate,
    GrantScopesReplace,
    GrantStatus,
    GrantStatusChange,
)

Row = dict[str, Any]

GRANT_AUDIT_FIELDS = (
    "application_id",
    "resource_id",
    "status",
    "approved_by",
    "approved_at",
    "revoked_at",
    "version",
)
_GRANTABLE_TENANT_STATUSES = ("PROVISIONING", "ACTIVE")

_GRANT_SELECT = sql.SQL(
    "SELECT g.id, g.tenant_id, g.application_id, a.client_id, a.name AS application_name, "
    "a.status AS application_status, g.resource_id, r.resource_key, r.audience, "
    "r.status AS resource_status, ta.status AS access_status, ta.expires_at AS access_expires_at, "
    "t.status AS tenant_status, "
    "g.status, g.approved_by, g.approved_at, g.revoked_at, g.created_at, g.updated_at, g.version "
    "FROM central_iam.application_resource_grants g "
    "JOIN central_iam.applications a ON a.id = g.application_id "
    "JOIN central_iam.api_resources r ON r.id = g.resource_id "
    "JOIN central_iam.tenants t ON t.id = g.tenant_id "
    "JOIN central_iam.application_tenant_access ta "
    "  ON ta.tenant_id = g.tenant_id AND ta.application_id = g.application_id"
)


def _conflict(code: str, detail: str) -> ApiError:
    return ApiError(409, code, detail)


def _grant_not_found() -> ApiError:
    return ApiError(404, "GRANT_NOT_FOUND", "The grant was not found.")


# ---------------------------------------------------------------- presentation


def _access_active(row: Row) -> bool:
    expires = row["access_expires_at"]
    return row["access_status"] == "ACTIVE" and (expires is None or expires > datetime.now(UTC))


def _blockers(row: Row) -> list[str]:
    reasons = []
    if row["tenant_status"] != "ACTIVE":  # SDD §3.2 check 2
        reasons.append(f"tenant is {row['tenant_status']}")
    if row["status"] != GrantStatus.APPROVED:
        reasons.append(f"grant is {row['status']}")
    if row["application_status"] != "ACTIVE":
        reasons.append(f"application is {row['application_status']}")
    if row["resource_status"] != "ACTIVE":
        reasons.append(f"API resource is {row['resource_status']}")
    if not _access_active(row):
        status = "EXPIRED" if row["access_status"] == "ACTIVE" else row["access_status"]
        reasons.append(f"tenant access is {status}")
    return reasons


async def _present(conn: Connection, rows: list[Row]) -> list[Row]:
    """Attach scopes and the effective state that token issuance will see."""
    scope_rows = await (
        await conn.execute(
            "SELECT sg.application_resource_grant_id AS grant_id, sg.scope_id, s.scope_value, "
            "sg.status, s.status AS scope_status FROM central_iam.application_scope_grants sg "
            "JOIN central_iam.oauth_scopes s ON s.id = sg.scope_id "
            "WHERE sg.application_resource_grant_id = ANY(%s) ORDER BY s.scope_value",
            ([r["id"] for r in rows],),
        )
    ).fetchall()
    out = []
    for row in rows:
        blockers = _blockers(row)
        effective = not blockers
        scopes = [
            {
                **s,
                "effective": effective
                and s["status"] == "APPROVED"
                and s["scope_status"] == "ACTIVE",
            }
            for s in scope_rows
            if s["grant_id"] == row["id"]
        ]
        out.append(
            {**row, "scopes": scopes, "effective": effective, "not_effective_because": blockers}
        )
    return out


async def _grant_row(conn: Connection, grant_id: UUID, *, for_update: bool = False) -> Row | None:
    return await (
        await conn.execute(
            sql.SQL("{} WHERE g.id = %s{}").format(
                _GRANT_SELECT, sql.SQL(" FOR UPDATE OF g") if for_update else sql.SQL("")
            ),
            (grant_id,),
        )
    ).fetchone()


async def get_grant(conn: Connection, grant_id: UUID) -> Row | None:
    """One grant of the tenant in context, presented."""
    row = await _grant_row(conn, grant_id)
    return None if row is None else (await _present(conn, [row]))[0]


async def list_grants(
    conn: Connection, *, application_id: UUID | None, resource_id: UUID | None
) -> list[Row]:
    """The tenant's grants, optionally for one application or resource."""
    where: list[sql.Composable] = [sql.SQL("true")]
    params: list[Any] = []
    if application_id is not None:
        where.append(sql.SQL("g.application_id = %s"))
        params.append(application_id)
    if resource_id is not None:
        where.append(sql.SQL("g.resource_id = %s"))
        params.append(resource_id)
    rows = await (
        await conn.execute(
            sql.SQL("{} WHERE {} ORDER BY a.name, r.resource_key, g.id").format(
                _GRANT_SELECT, sql.SQL(" AND ").join(where)
            ),
            params,
        )
    ).fetchall()
    return await _present(conn, rows)


# ---------------------------------------------------------------- rules


async def _check_approvable(
    conn: Connection, tenant: Row, application_id: UUID, resource_id: UUID
) -> None:
    """Rules for an APPROVED grant, on create and on re-approval (ADR-023)."""
    if tenant["status"] not in _GRANTABLE_TENANT_STATUSES:
        raise _conflict(
            "TENANT_NOT_AVAILABLE",
            "Grants can only be approved in a PROVISIONING or ACTIVE tenant.",
        )
    app = await (
        await conn.execute(
            "SELECT status FROM central_iam.applications WHERE id = %s FOR SHARE",
            (application_id,),
        )
    ).fetchone()
    if app is None:
        raise ApiError(404, "APPLICATION_NOT_FOUND", "The application was not found.")
    if app["status"] == "RETIRED":
        raise _conflict("APPLICATION_RETIRED", "A retired application cannot be granted APIs.")
    # Expiry compared on the database clock, like every other access check.
    access = await (
        await conn.execute(
            "SELECT (status = 'ACTIVE' AND (expires_at IS NULL OR expires_at > now())) AS active "
            "FROM central_iam.application_tenant_access WHERE application_id = %s FOR SHARE",
            (application_id,),
        )
    ).fetchone()
    if access is None or not access["active"]:
        raise _conflict(
            "TENANT_ACCESS_NOT_ACTIVE",
            "Grant the application access to this tenant first (it must be ACTIVE).",
        )
    resource = await (
        await conn.execute(
            "SELECT status FROM central_iam.api_resources WHERE id = %s FOR SHARE", (resource_id,)
        )
    ).fetchone()
    if resource is None:
        raise ApiError(404, "API_RESOURCE_NOT_FOUND", "The API resource was not found.")
    if resource["status"] != "ACTIVE":
        raise _conflict("API_RESOURCE_NOT_ACTIVE", "Only an ACTIVE API resource can be granted.")


async def _resolve_scopes(conn: Connection, resource_id: UUID, values: list[str]) -> list[Row]:
    """Scope rows of the resource for ``values``; all must exist and be ACTIVE.

    Raises:
        ApiError: 422 for unknown scopes, 409 for inactive ones (values not echoed).
    """
    if not values:
        return []
    rows = await (
        await conn.execute(
            "SELECT id, scope_value, status FROM central_iam.oauth_scopes "
            "WHERE resource_id = %s AND scope_value = ANY(%s) FOR SHARE",
            (resource_id, values),
        )
    ).fetchall()
    if len(rows) != len(values):
        raise ApiError(
            422,
            "UNKNOWN_SCOPE",
            f"{len(values) - len(rows)} of the scopes are not registered for this API resource.",
        )
    if any(r["status"] != "ACTIVE" for r in rows):
        raise _conflict("SCOPE_NOT_ACTIVE", "Only ACTIVE scopes can be granted.")
    return rows


async def _set_scopes(
    conn: Connection, tenant_id: UUID, grant: Row, wanted: list[Row], actor: UUID
) -> tuple[int, int]:
    """Make exactly ``wanted`` APPROVED under ``grant``. Returns (approved, revoked)."""
    existing = {
        r["scope_id"]: r
        for r in await (
            await conn.execute(
                "SELECT id, scope_id, status FROM central_iam.application_scope_grants "
                "WHERE application_resource_grant_id = %s FOR UPDATE",
                (grant["id"],),
            )
        ).fetchall()
    }
    wanted_ids = {r["id"] for r in wanted}
    approved = revoked = 0
    for scope_id in wanted_ids:
        current = existing.get(scope_id)
        if current is None:
            await conn.execute(
                "INSERT INTO central_iam.application_scope_grants (tenant_id, "
                "application_resource_grant_id, resource_id, scope_id, approved_by) "
                "VALUES (%s, %s, %s, %s, %s)",
                (tenant_id, grant["id"], grant["resource_id"], scope_id, actor),
            )
            approved += 1
        elif current["status"] != "APPROVED":
            await conn.execute(
                "UPDATE central_iam.application_scope_grants SET status = 'APPROVED', "
                "approved_by = %s, approved_at = now(), revoked_at = NULL WHERE id = %s",
                (actor, current["id"]),
            )
            approved += 1
    for scope_id, current in existing.items():
        if scope_id not in wanted_ids and current["status"] == "APPROVED":
            await conn.execute(
                "UPDATE central_iam.application_scope_grants SET status = 'REVOKED', "
                "revoked_at = now() WHERE id = %s",
                (current["id"],),
            )
            revoked += 1
    return approved, revoked


async def _bump(conn: Connection, grant_id: UUID) -> None:
    """Record a scope-set change on the grant itself (new version and ETag)."""
    await conn.execute(
        "UPDATE central_iam.application_resource_grants SET updated_at = clock_timestamp() "
        "WHERE id = %s",
        (grant_id,),
    )


# ---------------------------------------------------------------- mutations


async def create_grant(
    conn: Connection, tenant: Row, data: GrantCreate, actor: UUID
) -> tuple[Row | None, Row, tuple[int, int]]:
    """Approve a grant with its scopes. A REVOKED grant is approved again (its row is
    reused); any other existing grant is a conflict.

    Returns:
        (before or None if new, after, (scopes approved, scopes revoked))
    """
    await _check_approvable(conn, tenant, data.application_id, data.resource_id)
    scopes = await _resolve_scopes(conn, data.resource_id, data.scopes)
    existing = await (
        await conn.execute(
            "SELECT id FROM central_iam.application_resource_grants "
            "WHERE application_id = %s AND resource_id = %s FOR UPDATE",
            (data.application_id, data.resource_id),
        )
    ).fetchone()
    before: Row | None = None
    if existing is None:
        try:
            cur = await conn.execute(
                "INSERT INTO central_iam.application_resource_grants (tenant_id, application_id, "
                "resource_id, status, approved_by, approved_at) "
                "VALUES (%s, %s, %s, 'APPROVED', %s, now()) RETURNING id",
                (tenant["id"], data.application_id, data.resource_id, actor),
            )
        except psycopg.errors.UniqueViolation:
            raise _conflict(
                "GRANT_EXISTS", "The grant was created by a concurrent request."
            ) from None
        new = await cur.fetchone()
        assert new is not None  # noqa: S101 - INSERT ... RETURNING always yields a row
        grant_id = new["id"]
    else:
        grant_id = existing["id"]
        before = await get_grant(conn, grant_id)
        assert before is not None  # noqa: S101 - row was locked above
        if before["status"] != GrantStatus.REVOKED:
            raise _conflict(
                "GRANT_EXISTS",
                "The application already has a grant for this API resource; change its "
                "scopes or status instead.",
            )
        await conn.execute(
            "UPDATE central_iam.application_resource_grants SET status = 'APPROVED', "
            "approved_by = %s, approved_at = now(), revoked_at = NULL WHERE id = %s",
            (actor, grant_id),
        )
    grant = await _grant_row(conn, grant_id)
    assert grant is not None  # noqa: S101 - just written
    counts = await _set_scopes(conn, tenant["id"], grant, scopes, actor)
    after = await get_grant(conn, grant_id)
    assert after is not None  # noqa: S101 - just written
    return before, after, counts


async def replace_scopes(
    conn: Connection,
    tenant_id: UUID,
    grant_id: UUID,
    data: GrantScopesReplace,
    *,
    expected_version: int,
    actor: UUID,
) -> tuple[Row, Row, tuple[int, int]]:
    """Replace the approved scope set (optimistic concurrency)."""
    row = await _grant_row(conn, grant_id, for_update=True)
    if row is None:
        raise _grant_not_found()
    if row["version"] != expected_version:
        raise precondition_failed()
    if row["status"] == GrantStatus.REVOKED:
        raise _conflict("GRANT_REVOKED", "A revoked grant can't be changed; approve it again.")
    before = (await _present(conn, [row]))[0]
    current = {s["scope_value"] for s in before["scopes"] if s["status"] == "APPROVED"}
    # Newly added scopes must be ACTIVE; ones already approved may stay as they are.
    await _resolve_scopes(conn, row["resource_id"], [v for v in data.scopes if v not in current])
    wanted = await (
        await conn.execute(
            "SELECT id FROM central_iam.oauth_scopes WHERE resource_id = %s "
            "AND scope_value = ANY(%s)",
            (row["resource_id"], data.scopes),
        )
    ).fetchall()
    counts = await _set_scopes(conn, tenant_id, row, wanted, actor)
    await _bump(conn, grant_id)
    after = await get_grant(conn, grant_id)
    assert after is not None  # noqa: S101 - row was locked above
    return before, after, counts


async def change_status(
    conn: Connection, tenant: Row, grant_id: UUID, expected_version: int, change: GrantStatusChange
) -> tuple[Row, Row]:
    """Suspend, revoke (also revokes its scope grants) or re-approve a suspended grant."""
    row = await _grant_row(conn, grant_id, for_update=True)
    if row is None:
        raise _grant_not_found()
    if row["version"] != expected_version:
        raise precondition_failed()
    current = GrantStatus(row["status"])
    if change.status not in GRANT_TRANSITIONS[current]:
        hint = " Approve it again with POST /grants." if current is GrantStatus.REVOKED else ""
        raise _conflict(
            "INVALID_GRANT_TRANSITION",
            f"A grant cannot move from {current.value} to {change.status.value}.{hint}",
        )
    before = (await _present(conn, [row]))[0]
    if change.status is GrantStatus.APPROVED:
        await _check_approvable(conn, tenant, row["application_id"], row["resource_id"])
    revoked_at = datetime.now(UTC) if change.status is GrantStatus.REVOKED else None
    await conn.execute(
        "UPDATE central_iam.application_resource_grants SET status = %s, "
        "revoked_at = %s WHERE id = %s",
        (change.status.value, revoked_at, grant_id),
    )
    if change.status is GrantStatus.REVOKED:
        await conn.execute(
            "UPDATE central_iam.application_scope_grants SET status = 'REVOKED', "
            "revoked_at = now() WHERE application_resource_grant_id = %s AND status = 'APPROVED'",
            (grant_id,),
        )
    after = await get_grant(conn, grant_id)
    assert after is not None  # noqa: S101 - row was locked above
    return before, after


# ---------------------------------------------------------------- authorization decision


async def requested_grants_approved(
    conn: Connection,
    application_id: UUID,
    resources: list[str] | tuple[str, ...],
    api_scopes: list[str] | tuple[str, ...],
) -> bool:
    """SDD §3.2 checks 8-10 for an authorization request in the tenant in context.

    Every requested resource is ACTIVE with an APPROVED grant for the application,
    and every API scope is an APPROVED scope grant on an ACTIVE scope under one of
    them. Tenant, application and access state are checked by the caller.
    """
    if not resources:
        return not api_scopes
    rows = await (
        await conn.execute(
            "SELECT r.audience, ARRAY(SELECT s.scope_value "
            "  FROM central_iam.application_scope_grants sg "
            "  JOIN central_iam.oauth_scopes s ON s.id = sg.scope_id "
            "  WHERE sg.application_resource_grant_id = g.id AND sg.status = 'APPROVED' "
            "  AND s.status = 'ACTIVE') AS scopes "
            "FROM central_iam.application_resource_grants g "
            "JOIN central_iam.api_resources r ON r.id = g.resource_id "
            "WHERE g.application_id = %s AND g.status = 'APPROVED' AND r.status = 'ACTIVE' "
            "AND r.audience = ANY(%s)",
            (application_id, list(resources)),
        )
    ).fetchall()
    if {r["audience"] for r in rows} != set(resources):
        return False
    granted = {scope for r in rows for scope in r["scopes"]}
    return all(scope in granted for scope in api_scopes)
