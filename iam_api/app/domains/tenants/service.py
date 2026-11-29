"""Tenant, domain and policy operations. All SQL is parameterized and runs in
the caller's transaction (tenant/actor context already set)."""

import secrets
from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from app.core.database import Connection
from app.core.errors import ApiError, precondition_failed
from app.core.pagination import decode_cursor, encode_cursor
from app.domains.tenants.dns import challenge_record
from app.domains.tenants.models import (
    ACCESS_ENDING_STATUSES,
    TENANT_TRANSITIONS,
    DomainCreate,
    MinimumAssurance,
    TenantCreate,
    TenantPolicyConfig,
    TenantStatus,
    TenantStatusChange,
    TenantUpdate,
)

Row = dict[str, Any]

TENANT_AUDIT_FIELDS = ("tenant_key", "name", "status", "is_platform_tenant", "version")
DOMAIN_AUDIT_FIELDS = (
    "domain",
    "verification_method",
    "verification_status",
    "verified_at",
    "version",
)
POLICY_AUDIT_FIELDS = ("policy_version", "status", "effective_from", "policy_config", "version")

_TENANT_COLUMNS = sql.SQL(
    "id, tenant_key, name, status, is_platform_tenant, created_at, updated_at, version"
)
_TENANT_SORTS = {"tenant_key": "tenant_key", "created_at": "created_at", "name": "name"}


# ---------------------------------------------------------------- tenants


async def create_tenant(conn: Connection, data: TenantCreate) -> Row:
    """Insert a tenant in PROVISIONING. Duplicate keys raise 409."""
    try:
        cur = await conn.execute(
            sql.SQL(
                "INSERT INTO central_iam.tenants (tenant_key, name, status) "
                "VALUES (%s, %s, 'PROVISIONING') RETURNING {}"
            ).format(_TENANT_COLUMNS),
            (data.tenant_key, data.name),
        )
    except psycopg.errors.UniqueViolation:
        raise ApiError(409, "TENANT_KEY_EXISTS", "A tenant with this key already exists.") from None
    row = await cur.fetchone()
    assert row is not None  # noqa: S101 - INSERT ... RETURNING always yields a row
    return row


async def get_tenant(conn: Connection, tenant_id: UUID, *, for_update: bool = False) -> Row | None:
    """Fetch one tenant."""
    query = sql.SQL("SELECT {} FROM central_iam.tenants WHERE id = %s{}").format(
        _TENANT_COLUMNS, sql.SQL(" FOR UPDATE") if for_update else sql.SQL("")
    )
    return await (await conn.execute(query, (tenant_id,))).fetchone()


async def list_tenants(
    conn: Connection,
    *,
    status: TenantStatus | None,
    key_prefix: str | None,
    sort: Literal["tenant_key", "created_at", "name"],
    order: Literal["asc", "desc"],
    limit: int,
    cursor: str | None,
) -> tuple[list[Row], str | None]:
    """Keyset-paginated listing over an allowlisted sort column."""
    column = sql.Identifier(_TENANT_SORTS[sort])
    direction = sql.SQL("ASC" if order == "asc" else "DESC")
    comparator = sql.SQL(">" if order == "asc" else "<")
    where: list[sql.Composable] = [sql.SQL("true")]
    params: list[Any] = []
    if status is not None:
        where.append(sql.SQL("status = %s"))
        params.append(status.value)
    if key_prefix:
        where.append(sql.SQL("tenant_key LIKE %s"))
        params.append(
            key_prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        )
    if cursor is not None:
        value, last_id = decode_cursor(cursor)
        cast = sql.SQL("::timestamptz") if sort == "created_at" else sql.SQL("::text")
        where.append(
            sql.SQL("({col}, id) {cmp} (%s{cast}, %s)").format(
                col=column, cmp=comparator, cast=cast
            )
        )
        params.extend([value, last_id])
    query = sql.SQL(
        "SELECT {cols} FROM central_iam.tenants WHERE {where} "
        "ORDER BY {col} {dir}, id {dir} LIMIT %s"
    ).format(cols=_TENANT_COLUMNS, where=sql.SQL(" AND ").join(where), col=column, dir=direction)
    params.append(limit + 1)
    rows = await (await conn.execute(query, params)).fetchall()
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        last = rows[-1]
        next_cursor = encode_cursor(last[_TENANT_SORTS[sort]], last["id"])
    return rows, next_cursor


async def update_tenant(
    conn: Connection, tenant_id: UUID, expected_version: int, data: TenantUpdate
) -> tuple[Row, Row]:
    """Rename a tenant with optimistic concurrency. Returns (before, after)."""
    before = await get_tenant(conn, tenant_id, for_update=True)
    if before is None:
        raise ApiError(404, "TENANT_NOT_FOUND", "The tenant was not found.")
    if before["version"] != expected_version:
        raise precondition_failed()
    cur = await conn.execute(
        sql.SQL("UPDATE central_iam.tenants SET name = %s WHERE id = %s RETURNING {}").format(
            _TENANT_COLUMNS
        ),
        (data.name, tenant_id),
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    return before, after


@dataclass(frozen=True)
class RevocationCounts:
    sso_sessions: int = 0
    refresh_token_families: int = 0
    refresh_tokens: int = 0
    logout_notifications: int = 0


_REVOKE_TENANT_SQL = """
WITH revoked_sso AS (
  UPDATE central_iam.sso_sessions
     SET status = 'REVOKED', revoked_at = now(), revocation_reason = %(reason)s
   WHERE tenant_id = %(tenant)s AND status = 'ACTIVE'
  RETURNING id),
revoked_app AS (
  UPDATE central_iam.application_sessions
     SET status = 'REVOKED', revoked_at = now(), revocation_reason = %(reason)s
   WHERE tenant_id = %(tenant)s AND status = 'ACTIVE'
  RETURNING sso_session_id, application_id),
revoked_families AS (
  UPDATE central_iam.refresh_token_families
     SET status = 'REVOKED', revoked_at = now(), revocation_reason = %(reason)s
   WHERE tenant_id = %(tenant)s AND status = 'ACTIVE'
  RETURNING id),
revoked_tokens AS (
  UPDATE central_iam.refresh_tokens
     SET status = 'REVOKED', revoked_at = now()
   WHERE tenant_id = %(tenant)s AND status = 'ACTIVE'
  RETURNING id),
queued AS (
  INSERT INTO central_iam.logout_notifications (tenant_id, sso_session_id, application_id)
  SELECT DISTINCT %(tenant)s::uuid, ra.sso_session_id, ra.application_id
    FROM revoked_app ra
    JOIN central_iam.applications a
      ON a.id = ra.application_id AND a.backchannel_logout_uri IS NOT NULL
  ON CONFLICT (sso_session_id, application_id) DO NOTHING
  RETURNING id)
SELECT (SELECT count(*) FROM revoked_sso)      AS sso_sessions,
       (SELECT count(*) FROM revoked_families) AS refresh_token_families,
       (SELECT count(*) FROM revoked_tokens)   AS refresh_tokens,
       (SELECT count(*) FROM queued)           AS logout_notifications
"""


async def revoke_tenant_sessions(
    conn: Connection, tenant_id: UUID, reason: str
) -> RevocationCounts:
    """Revoke every active SSO/application session and refresh family in the tenant,
    and queue back-channel logout for applications that registered it (ADR-017)."""
    row = await (
        await conn.execute(_REVOKE_TENANT_SQL, {"tenant": tenant_id, "reason": reason})
    ).fetchone()
    assert row is not None  # noqa: S101 - aggregate query always returns a row
    return RevocationCounts(**{k: int(v) for k, v in row.items()})


async def change_tenant_status(
    conn: Connection, tenant_id: UUID, expected_version: int, change: TenantStatusChange
) -> tuple[Row, Row, RevocationCounts]:
    """Apply a lifecycle transition. Returns (before, after, revocations).

    Raises:
        ApiError: 404/412, or 409 for an invalid transition, the platform
            tenant, or a tenant not ready to activate.
    """
    before = await get_tenant(conn, tenant_id, for_update=True)
    if before is None:
        raise ApiError(404, "TENANT_NOT_FOUND", "The tenant was not found.")
    if before["version"] != expected_version:
        raise precondition_failed()
    current = TenantStatus(before["status"])
    if before["is_platform_tenant"]:
        raise ApiError(
            409,
            "PLATFORM_TENANT_PROTECTED",
            "The platform tenant's status cannot be changed through the API.",
        )
    if change.status not in TENANT_TRANSITIONS[current]:
        raise ApiError(
            409,
            "INVALID_TENANT_TRANSITION",
            f"A tenant cannot move from {current.value} to {change.status.value}.",
        )
    if change.status is TenantStatus.ACTIVE:
        missing = await _activation_blockers(conn)
        if missing:
            raise ApiError(
                409,
                "TENANT_NOT_READY",
                "The tenant cannot be activated yet: " + "; ".join(missing) + ".",
            )

    cur = await conn.execute(
        sql.SQL("UPDATE central_iam.tenants SET status = %s WHERE id = %s RETURNING {}").format(
            _TENANT_COLUMNS
        ),
        (change.status.value, tenant_id),
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    counts = RevocationCounts()
    if change.status in ACCESS_ENDING_STATUSES:
        counts = await revoke_tenant_sessions(
            conn, tenant_id, f"tenant_{change.status.value.lower()}"
        )
    return before, after, counts


async def _activation_blockers(conn: Connection) -> list[str]:
    """What is missing before a tenant may become ACTIVE (SDD §3.4)."""
    row = await (
        await conn.execute(
            "SELECT "
            "  EXISTS (SELECT 1 FROM central_iam.tenant_policies "
            "          WHERE status = 'ACTIVE') AS policy,"
            "  EXISTS (SELECT 1 FROM central_iam.identity_providers "
            "          WHERE status = 'ACTIVE') AS idp"
        )
    ).fetchone()
    assert row is not None  # noqa: S101 - scalar query always returns a row
    blockers = []
    if not row["policy"]:
        blockers.append("activate a tenant policy")
    if not row["idp"]:
        blockers.append("configure and activate an identity provider")
    return blockers


# ---------------------------------------------------------------- domains

_DOMAIN_COLUMNS = sql.SQL(
    "id, tenant_id, domain, verification_method, verification_challenge, verification_status, "
    "verified_at, created_at, updated_at, version"
)


def present_domain(row: Row) -> Row:
    """Add the DNS record the owner must publish; hide the raw challenge column."""
    name, value = challenge_record(row["domain"], row["verification_challenge"] or "")
    return {
        **{k: v for k, v in row.items() if k != "verification_challenge"},
        "dns_record_name": name,
        "dns_record_value": value,
    }


async def add_domain(conn: Connection, tenant_id: UUID, data: DomainCreate) -> Row:
    """Register a PENDING domain with a fresh challenge. Domains are globally unique."""
    try:
        cur = await conn.execute(
            sql.SQL(
                "INSERT INTO central_iam.tenant_domains "
                "(tenant_id, domain, verification_method, verification_challenge) "
                "VALUES (%s, %s, 'DNS_TXT', %s) RETURNING {}"
            ).format(_DOMAIN_COLUMNS),
            (tenant_id, data.domain, secrets.token_urlsafe(32)),
        )
    except psycopg.errors.UniqueViolation:
        raise ApiError(409, "DOMAIN_TAKEN", "This domain is already registered.") from None
    row = await cur.fetchone()
    assert row is not None  # noqa: S101 - INSERT ... RETURNING always yields a row
    return row


async def list_domains(conn: Connection) -> list[Row]:
    """All domains of the tenant in context."""
    return await (
        await conn.execute(
            sql.SQL("SELECT {} FROM central_iam.tenant_domains ORDER BY domain").format(
                _DOMAIN_COLUMNS
            )
        )
    ).fetchall()


async def get_domain(conn: Connection, domain_id: UUID, *, for_update: bool = False) -> Row | None:
    """One domain of the tenant in context (RLS hides other tenants' rows)."""
    query = sql.SQL("SELECT {} FROM central_iam.tenant_domains WHERE id = %s{}").format(
        _DOMAIN_COLUMNS, sql.SQL(" FOR UPDATE") if for_update else sql.SQL("")
    )
    return await (await conn.execute(query, (domain_id,))).fetchone()


async def mark_domain_verified(
    conn: Connection,
    domain_id: UUID,
    *,
    method: Literal["DNS_TXT", "MANUAL"],
    challenge: str | None,
) -> tuple[Row, Row]:
    """Mark verified, provided the domain and its challenge are unchanged since the check."""
    before = await get_domain(conn, domain_id, for_update=True)
    if before is None:
        raise ApiError(404, "DOMAIN_NOT_FOUND", "The domain was not found.")
    if before["verification_status"] == "VERIFIED":
        raise ApiError(409, "DOMAIN_ALREADY_VERIFIED", "The domain is already verified.")
    if challenge is not None and before["verification_challenge"] != challenge:
        raise precondition_failed()
    cur = await conn.execute(
        sql.SQL(
            "UPDATE central_iam.tenant_domains SET verification_status = 'VERIFIED', "
            "verified_at = now(), verification_method = %s WHERE id = %s RETURNING {}"
        ).format(_DOMAIN_COLUMNS),
        (method, domain_id),
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    return before, after


async def disable_domain(
    conn: Connection, domain_id: UUID, expected_version: int
) -> tuple[Row, Row]:
    """Stop using a domain for home-realm discovery; re-enabling needs re-verification."""
    before = await get_domain(conn, domain_id, for_update=True)
    if before is None:
        raise ApiError(404, "DOMAIN_NOT_FOUND", "The domain was not found.")
    if before["version"] != expected_version:
        raise precondition_failed()
    if before["verification_status"] == "DISABLED":
        raise ApiError(409, "DOMAIN_ALREADY_DISABLED", "The domain is already disabled.")
    cur = await conn.execute(
        sql.SQL(
            "UPDATE central_iam.tenant_domains SET verification_status = 'DISABLED', "
            "verification_challenge = %s WHERE id = %s RETURNING {}"
        ).format(_DOMAIN_COLUMNS),
        (secrets.token_urlsafe(32), domain_id),  # new challenge: old TXT records stop counting
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    return before, after


# ---------------------------------------------------------------- policies

_POLICY_COLUMNS = sql.SQL(
    "id, tenant_id, policy_version, status, effective_from, policy_config, created_at, version"
)


def present_policy(row: Row) -> Row:
    """Expose ``policy_config`` as ``config``."""
    return {
        **{k: v for k, v in row.items() if k != "policy_config"},
        "config": row["policy_config"],
    }


async def list_policies(conn: Connection) -> list[Row]:
    """All policy versions of the tenant in context, newest first."""
    return await (
        await conn.execute(
            sql.SQL(
                "SELECT {} FROM central_iam.tenant_policies ORDER BY policy_version DESC"
            ).format(_POLICY_COLUMNS)
        )
    ).fetchall()


async def get_policy(
    conn: Connection, policy_version: int, *, for_update: bool = False
) -> Row | None:
    """One policy version of the tenant in context."""
    query = sql.SQL(
        "SELECT {} FROM central_iam.tenant_policies WHERE policy_version = %s{}"
    ).format(_POLICY_COLUMNS, sql.SQL(" FOR UPDATE") if for_update else sql.SQL(""))
    return await (await conn.execute(query, (policy_version,))).fetchone()


async def get_active_policy(conn: Connection) -> Row | None:
    """The ACTIVE policy of the tenant in context, if any."""
    query = sql.SQL("SELECT {} FROM central_iam.tenant_policies WHERE status = 'ACTIVE'").format(
        _POLICY_COLUMNS
    )
    return await (await conn.execute(query)).fetchone()


async def create_policy(conn: Connection, tenant: Row, config: TenantPolicyConfig) -> Row:
    """Add the next policy version as a DRAFT."""
    if tenant["is_platform_tenant"] and config.minimum_assurance is MinimumAssurance.SINGLE_FACTOR:
        raise ApiError(
            422,
            "PLATFORM_POLICY_TOO_WEAK",
            "The platform tenant's policy must require at least MFA.",
        )
    # Serialise version allocation per tenant; the unique constraint is the backstop.
    await conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"policy:{tenant['id']}",))
    cur = await conn.execute(
        sql.SQL(
            "INSERT INTO central_iam.tenant_policies "
            "(tenant_id, policy_version, policy_config, status) "
            "SELECT %s, coalesce(max(policy_version), 0) + 1, %s, 'DRAFT' "
            "FROM central_iam.tenant_policies RETURNING {}"
        ).format(_POLICY_COLUMNS),
        (tenant["id"], Jsonb(config.model_dump(mode="json", exclude_none=True))),
    )
    row = await cur.fetchone()
    assert row is not None  # noqa: S101 - INSERT ... RETURNING always yields a row
    return row


async def activate_policy(
    conn: Connection, policy_version: int, expected_version: int
) -> tuple[Row | None, Row]:
    """Make a policy version ACTIVE; the previous ACTIVE one becomes INACTIVE.

    Returns (previously active, newly active).
    """
    target = await get_policy(conn, policy_version, for_update=True)
    if target is None:
        raise ApiError(404, "POLICY_NOT_FOUND", "The policy version was not found.")
    if target["version"] != expected_version:
        raise precondition_failed()
    if target["status"] == "ACTIVE":
        raise ApiError(409, "POLICY_ALREADY_ACTIVE", "This policy version is already active.")
    previous = await get_active_policy(conn)
    if previous is not None:
        await conn.execute(
            "UPDATE central_iam.tenant_policies SET status = 'INACTIVE' WHERE id = %s",
            (previous["id"],),
        )
    cur = await conn.execute(
        sql.SQL(
            "UPDATE central_iam.tenant_policies SET status = 'ACTIVE', effective_from = now() "
            "WHERE id = %s RETURNING {}"
        ).format(_POLICY_COLUMNS),
        (target["id"],),
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    return previous, after
