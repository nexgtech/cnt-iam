"""Global API resources and scopes (ADR-023, ADR-031). Platform transaction; all
SQL parameterized. Rows are never deleted: lifecycle is status."""

from typing import Any, Literal
from uuid import UUID

import psycopg
from psycopg import sql

from app.core.database import Connection
from app.core.errors import ApiError, precondition_failed
from app.core.pagination import decode_cursor, encode_cursor
from app.domains.catalog.models import (
    CATALOG_TRANSITIONS,
    CatalogStatus,
    ResourceCreate,
    ResourceUpdate,
    ScopeCreate,
    ScopeUpdate,
    StatusChange,
)

Row = dict[str, Any]

RESOURCE_AUDIT_FIELDS = (
    "resource_key",
    "name",
    "audience",
    "owner_reference",
    "status",
    "introspection_client_id",
    "version",
)
SCOPE_AUDIT_FIELDS = ("resource_id", "scope_value", "description", "status", "version")

_RESOURCE_COLUMNS = sql.SQL(
    "id, resource_key, name, audience, owner_reference, status, introspection_client_id, "
    "created_at, updated_at, version"
)
_SCOPE_COLUMNS = sql.SQL(
    "id, resource_id, scope_value, description, status, created_at, updated_at, version"
)
_RESOURCE_SORTS = {"resource_key": "resource_key", "name": "name", "created_at": "created_at"}


def _resource_not_found() -> ApiError:
    return ApiError(404, "API_RESOURCE_NOT_FOUND", "The API resource was not found.")


def _conflict(code: str, detail: str) -> ApiError:
    return ApiError(409, code, detail)


async def _scopes(conn: Connection, resource_ids: list[UUID]) -> dict[UUID, list[Row]]:
    rows = await (
        await conn.execute(
            sql.SQL(
                "SELECT {} FROM central_iam.oauth_scopes WHERE resource_id = ANY(%s) "
                "ORDER BY scope_value"
            ).format(_SCOPE_COLUMNS),
            (resource_ids,),
        )
    ).fetchall()
    grouped: dict[UUID, list[Row]] = {rid: [] for rid in resource_ids}
    for row in rows:
        grouped[row["resource_id"]].append(row)
    return grouped


async def _with_scopes(conn: Connection, rows: list[Row]) -> list[Row]:
    scopes = await _scopes(conn, [r["id"] for r in rows])
    return [{**r, "scopes": scopes[r["id"]]} for r in rows]


async def get_resource(
    conn: Connection, resource_id: UUID, *, for_update: bool = False
) -> Row | None:
    """One resource with its scopes."""
    row = await (
        await conn.execute(
            sql.SQL("SELECT {} FROM central_iam.api_resources WHERE id = %s{}").format(
                _RESOURCE_COLUMNS, sql.SQL(" FOR UPDATE") if for_update else sql.SQL("")
            ),
            (resource_id,),
        )
    ).fetchone()
    return None if row is None else (await _with_scopes(conn, [row]))[0]


async def list_resources(
    conn: Connection,
    *,
    status: CatalogStatus | None,
    sort: Literal["resource_key", "name", "created_at"],
    order: Literal["asc", "desc"],
    limit: int,
    cursor: str | None,
) -> tuple[list[Row], str | None]:
    """Keyset-paginated listing over an allowlisted sort column (scopes in one query)."""
    column = sql.Identifier(_RESOURCE_SORTS[sort])
    direction = sql.SQL("ASC" if order == "asc" else "DESC")
    comparator = sql.SQL(">" if order == "asc" else "<")
    where: list[sql.Composable] = [sql.SQL("true")]
    params: list[Any] = []
    if status is not None:
        where.append(sql.SQL("status = %s"))
        params.append(status.value)
    if cursor is not None:
        value, last_id = decode_cursor(cursor)
        cast = sql.SQL("::timestamptz") if sort == "created_at" else sql.SQL("::text")
        where.append(
            sql.SQL("({col}, id) {cmp} (%s{cast}, %s)").format(
                col=column, cmp=comparator, cast=cast
            )
        )
        params.extend([value, last_id])
    params.append(limit + 1)
    rows = await (
        await conn.execute(
            sql.SQL(
                "SELECT {cols} FROM central_iam.api_resources WHERE {where} "
                "ORDER BY {col} {dir}, id {dir} LIMIT %s"
            ).format(
                cols=_RESOURCE_COLUMNS,
                where=sql.SQL(" AND ").join(where),
                col=column,
                dir=direction,
            ),
            params,
        )
    ).fetchall()
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = encode_cursor(rows[-1][_RESOURCE_SORTS[sort]], rows[-1]["id"])
    return await _with_scopes(conn, rows), next_cursor


async def _insert_scope(conn: Connection, resource_id: UUID, scope: ScopeCreate) -> Row:
    try:
        cur = await conn.execute(
            sql.SQL(
                "INSERT INTO central_iam.oauth_scopes (resource_id, scope_value, description) "
                "VALUES (%s, %s, %s) RETURNING {}"
            ).format(_SCOPE_COLUMNS),
            (resource_id, scope.scope_value, scope.description),
        )
    except psycopg.errors.UniqueViolation:
        raise _conflict("SCOPE_EXISTS", "The resource already has this scope.") from None
    row = await cur.fetchone()
    assert row is not None  # noqa: S101 - INSERT ... RETURNING always yields a row
    return row


async def create_resource(conn: Connection, data: ResourceCreate) -> Row:
    """Register a resource (ACTIVE) and its scopes.

    Raises:
        ApiError: 409 for a duplicate key or audience.
    """
    try:
        cur = await conn.execute(
            sql.SQL(
                "INSERT INTO central_iam.api_resources (resource_key, name, audience, "
                "owner_reference) VALUES (%s, %s, %s, %s) RETURNING {}"
            ).format(_RESOURCE_COLUMNS),
            (data.resource_key, data.name, data.audience, data.owner_reference),
        )
    except psycopg.errors.UniqueViolation as exc:
        if exc.diag.constraint_name and "audience" in exc.diag.constraint_name:
            raise _conflict(
                "AUDIENCE_EXISTS", "Another API resource already uses this audience."
            ) from None
        raise _conflict(
            "RESOURCE_KEY_EXISTS", "Another API resource already uses this key."
        ) from None
    row = await cur.fetchone()
    assert row is not None  # noqa: S101 - INSERT ... RETURNING always yields a row
    for scope in data.scopes:
        await _insert_scope(conn, row["id"], scope)
    return (await _with_scopes(conn, [row]))[0]


async def _locked_mutable(conn: Connection, resource_id: UUID, expected_version: int) -> Row:
    before = await get_resource(conn, resource_id, for_update=True)
    if before is None:
        raise _resource_not_found()
    if before["version"] != expected_version:
        raise precondition_failed()
    if before["status"] == CatalogStatus.RETIRED:
        raise _conflict("API_RESOURCE_RETIRED", "A retired API resource cannot be changed.")
    return before


async def update_resource(
    conn: Connection, resource_id: UUID, expected_version: int, data: ResourceUpdate
) -> tuple[Row, Row]:
    """Partial update. The introspection client must be a confidential, non-retired app."""
    before = await _locked_mutable(conn, resource_id, expected_version)
    fields = data.model_fields_set
    changes: dict[str, Any] = {
        name: getattr(data, name)
        for name in ("name", "owner_reference", "introspection_client_id")
        if name in fields
    }
    if data.introspection_client_id is not None:
        app = await (
            await conn.execute(
                "SELECT status, client_auth_method FROM central_iam.applications "
                "WHERE id = %s FOR SHARE",
                (data.introspection_client_id,),
            )
        ).fetchone()
        if app is None:
            raise ApiError(404, "APPLICATION_NOT_FOUND", "The application was not found.")
        if app["client_auth_method"] == "NONE" or app["status"] == "RETIRED":
            raise _conflict(
                "INTROSPECTION_CLIENT_INVALID",
                "The introspection client must be a confidential, non-retired application "
                "(ADR-031).",
            )
    assignments = sql.SQL(", ").join(
        sql.SQL("{} = %s").format(sql.Identifier(name)) for name in changes
    )
    cur = await conn.execute(
        sql.SQL("UPDATE central_iam.api_resources SET {} WHERE id = %s RETURNING {}").format(
            assignments, _RESOURCE_COLUMNS
        ),
        [*changes.values(), resource_id],
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    return before, (await _with_scopes(conn, [after]))[0]


async def change_resource_status(
    conn: Connection, resource_id: UUID, expected_version: int, change: StatusChange
) -> tuple[Row, Row]:
    """ACTIVE <-> DISABLED, or RETIRED (final). Token issuance checks the status
    (SDD §3.2 check 8), so no tokens are issued for a non-ACTIVE resource."""
    before = await get_resource(conn, resource_id, for_update=True)
    if before is None:
        raise _resource_not_found()
    if before["version"] != expected_version:
        raise precondition_failed()
    current = CatalogStatus(before["status"])
    if change.status not in CATALOG_TRANSITIONS[current]:
        raise _conflict(
            "INVALID_API_RESOURCE_TRANSITION",
            f"An API resource cannot move from {current.value} to {change.status.value}.",
        )
    cur = await conn.execute(
        sql.SQL(
            "UPDATE central_iam.api_resources SET status = %s WHERE id = %s RETURNING {}"
        ).format(_RESOURCE_COLUMNS),
        (change.status.value, resource_id),
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    return before, (await _with_scopes(conn, [after]))[0]


# ---------------------------------------------------------------- scopes


async def add_scope(conn: Connection, resource_id: UUID, data: ScopeCreate) -> Row:
    """Add a scope to a non-retired resource."""
    resource = await get_resource(conn, resource_id, for_update=True)
    if resource is None:
        raise _resource_not_found()
    if resource["status"] == CatalogStatus.RETIRED:
        raise _conflict("API_RESOURCE_RETIRED", "A retired API resource cannot get new scopes.")
    return await _insert_scope(conn, resource_id, data)


async def update_scope(
    conn: Connection, resource_id: UUID, scope_id: UUID, data: ScopeUpdate
) -> tuple[Row, Row]:
    """Change a scope's description or status. RETIRED is final."""
    before = await (
        await conn.execute(
            sql.SQL(
                "SELECT {} FROM central_iam.oauth_scopes WHERE id = %s AND resource_id = %s "
                "FOR UPDATE"
            ).format(_SCOPE_COLUMNS),
            (scope_id, resource_id),
        )
    ).fetchone()
    if before is None:
        raise ApiError(404, "SCOPE_NOT_FOUND", "The scope was not found.")
    current = CatalogStatus(before["status"])
    if current is CatalogStatus.RETIRED:
        raise _conflict("SCOPE_RETIRED", "A retired scope cannot be changed.")
    changes: dict[str, Any] = {}
    if "description" in data.model_fields_set:
        changes["description"] = data.description
    if data.status is not None and data.status is not current:
        if data.status not in CATALOG_TRANSITIONS[current]:
            raise _conflict(
                "INVALID_SCOPE_TRANSITION",
                f"A scope cannot move from {current.value} to {data.status.value}.",
            )
        changes["status"] = data.status.value
    if not changes:
        return before, before
    assignments = sql.SQL(", ").join(
        sql.SQL("{} = %s").format(sql.Identifier(name)) for name in changes
    )
    cur = await conn.execute(
        sql.SQL("UPDATE central_iam.oauth_scopes SET {} WHERE id = %s RETURNING {}").format(
            assignments, _SCOPE_COLUMNS
        ),
        [*changes.values(), scope_id],
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    return before, after
