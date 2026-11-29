"""Identity-provider and membership operations, in the caller's tenant-scoped transaction."""

from typing import Any
from uuid import UUID, uuid4

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from app.core.database import Connection
from app.core.errors import ApiError, precondition_failed
from app.core.pagination import decode_cursor, encode_cursor
from app.core.secrets import SecretReference, SecretReferenceError
from app.domains.federation.models import (
    IDP_TRANSITIONS,
    MEMBERSHIP_TRANSITIONS,
    AppOwnership,
    IdentityProviderCreate,
    IdentityProviderStatusChange,
    IdentityProviderUpdate,
    IdpStatus,
    MembershipCreate,
    MembershipStatus,
    MembershipStatusChange,
    MembershipType,
    MembershipUpdate,
    entra_issuer,
)
from app.domains.sessions.revocation import RevocationCounts, revoke_sessions

Row = dict[str, Any]

IDP_AUDIT_FIELDS = (
    "provider_name",
    "entra_tenant_id",
    "issuer",
    "status",
    "app_ownership",
    "entra_client_id",
    "client_auth_method",
    "client_secret_reference",
    "certificate_thumbprint",
    "assurance_context_map",
    "allowed_claims",
    "version",
)
MEMBERSHIP_AUDIT_FIELDS = (
    "principal_id",
    "membership_type",
    "source",
    "status",
    "oid",
    "expires_at",
    "version",
)

# ---------------------------------------------------------------- identity providers

_IDP_SELECT = sql.SQL(
    "SELECT p.id, p.tenant_id, p.provider_type, p.provider_name, p.entra_tenant_id, p.issuer, "
    "p.authority_url, p.status, p.app_ownership, p.entra_client_id, p.client_auth_method, "
    "p.client_secret_reference, p.certificate_thumbprint, p.credential_status, "
    "p.credential_expires_at, p.credential_checked_at, p.credential_check_code, "
    "p.assurance_context_map, p.allowed_claims, p.created_at, p.updated_at, p.version, "
    "(SELECT count(*) FROM central_iam.external_identities e "
    " WHERE e.identity_provider_id = p.id)::int AS linked_identities "
    "FROM central_iam.identity_providers p"
)


def _directory_taken() -> ApiError:
    return ApiError(
        409,
        "DIRECTORY_ALREADY_REGISTERED",
        "This Entra directory is already configured for a tenant (one directory per tenant).",
    )


def _secret_reference(value: str | None, *, allow_env: bool) -> str | None:
    """Validate a secret reference (never a value) and return its canonical form."""
    if value is None:
        return None
    try:
        return str(SecretReference.parse(value, allow_env=allow_env))
    except SecretReferenceError as exc:
        raise ApiError(422, "INVALID_SECRET_REFERENCE", str(exc)) from None


async def get_idp(conn: Connection, idp_id: UUID, *, for_update: bool = False) -> Row | None:
    """One IdP of the tenant in context."""
    if for_update:
        await conn.execute(
            "SELECT 1 FROM central_iam.identity_providers WHERE id = %s FOR UPDATE", (idp_id,)
        )
    query = sql.SQL("{} WHERE p.id = %s").format(_IDP_SELECT)
    return await (await conn.execute(query, (idp_id,))).fetchone()


async def list_idps(conn: Connection) -> list[Row]:
    """All IdPs of the tenant in context."""
    query = sql.SQL("{} ORDER BY p.created_at, p.id").format(_IDP_SELECT)
    return await (await conn.execute(query)).fetchall()


async def create_idp(
    conn: Connection, tenant_id: UUID, data: IdentityProviderCreate, *, allow_env_references: bool
) -> Row:
    """Configure an Entra directory in PENDING. Issuer and authority are derived."""
    issuer = entra_issuer(data.entra_tenant_id)
    reference = _secret_reference(data.client_secret_reference, allow_env=allow_env_references)
    customer = data.app_ownership is AppOwnership.CUSTOMER_APP
    try:
        cur = await conn.execute(
            "INSERT INTO central_iam.identity_providers "
            "(tenant_id, provider_name, entra_tenant_id, issuer, authority_url, status, "
            " app_ownership, entra_client_id, client_auth_method, client_secret_reference, "
            " certificate_thumbprint, credential_status, assurance_context_map, allowed_claims) "
            "VALUES (%s, %s, %s, %s, %s, 'PENDING', %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (
                tenant_id,
                data.provider_name,
                data.entra_tenant_id,
                issuer,
                issuer,
                data.app_ownership.value,
                data.entra_client_id,
                data.client_auth_method.value if data.client_auth_method else None,
                reference,
                data.certificate_thumbprint,
                "UNKNOWN" if customer else None,
                Jsonb({k: v.value for k, v in data.assurance_context_map.items()}),
                Jsonb(list(data.allowed_claims)),
            ),
        )
    except psycopg.errors.UniqueViolation:
        raise _directory_taken() from None
    created = await cur.fetchone()
    assert created is not None  # noqa: S101 - INSERT ... RETURNING always yields a row
    row = await get_idp(conn, created["id"])
    assert row is not None  # noqa: S101 - just inserted
    return row


def _idp_update_assignments(
    before: Row, data: IdentityProviderUpdate, *, allow_env_references: bool
) -> tuple[list[sql.Composable], list[Any]]:
    """SET clauses for an IdP update, enforcing the per-field rules."""
    sets: list[sql.Composable] = []
    params: list[Any] = []

    def assign(clause: str, *values: Any) -> None:
        sets.append(sql.SQL(clause))
        params.extend(values)

    if data.provider_name is not None:
        assign("provider_name = %s", data.provider_name)
    if data.entra_tenant_id is not None and data.entra_tenant_id != before["entra_tenant_id"]:
        if before["linked_identities"]:
            raise ApiError(
                409,
                "IDENTITY_PROVIDER_HAS_LINKED_IDENTITIES",
                "The directory cannot change while identities are linked to it. Configure a "
                "new identity provider for the new directory and retire this one.",
            )
        issuer = entra_issuer(data.entra_tenant_id)
        assign(
            "entra_tenant_id = %s, issuer = %s, authority_url = %s",
            data.entra_tenant_id,
            issuer,
            issuer,
        )
    customer_changes = {
        "entra_client_id": data.entra_client_id,
        "client_secret_reference": _secret_reference(
            data.client_secret_reference, allow_env=allow_env_references
        ),
        "certificate_thumbprint": data.certificate_thumbprint,
    }
    changed = {k: v for k, v in customer_changes.items() if v is not None and v != before[k]}
    if changed:
        if before["app_ownership"] != "CUSTOMER_APP":
            raise ApiError(
                422,
                "NOT_A_CUSTOMER_APP",
                "Client credentials apply only to customer-app identity providers.",
            )
        if "certificate_thumbprint" in changed and before["client_auth_method"] != "CERTIFICATE":
            raise ApiError(
                422, "NOT_A_CERTIFICATE_APP", "This app authenticates with a client secret."
            )
        for column, value in changed.items():
            assign(f"{column} = %s", value)
        # A new app or credential location: what was observed no longer applies.
        assign(
            "credential_status = 'UNKNOWN', credential_expires_at = NULL, "
            "credential_checked_at = NULL, credential_check_code = NULL"
        )
    if data.assurance_context_map is not None:
        assign(
            "assurance_context_map = %s",
            Jsonb({k: v.value for k, v in data.assurance_context_map.items()}),
        )
    if data.allowed_claims is not None:
        assign("allowed_claims = %s", Jsonb(list(data.allowed_claims)))
    return sets, params


async def update_idp(
    conn: Connection,
    idp_id: UUID,
    expected_version: int,
    data: IdentityProviderUpdate,
    *,
    allow_env_references: bool,
) -> tuple[Row, Row]:
    """Change name, directory, customer-app details, assurance mapping or claims."""
    before = await get_idp(conn, idp_id, for_update=True)
    if before is None:
        raise ApiError(404, "IDENTITY_PROVIDER_NOT_FOUND", "The identity provider was not found.")
    if before["version"] != expected_version:
        raise precondition_failed()
    if before["status"] == IdpStatus.RETIRED:
        raise ApiError(
            409, "IDENTITY_PROVIDER_RETIRED", "A retired identity provider is read-only."
        )
    sets, params = _idp_update_assignments(before, data, allow_env_references=allow_env_references)
    if sets:
        try:
            await conn.execute(
                sql.SQL("UPDATE central_iam.identity_providers SET {} WHERE id = %s").format(
                    sql.SQL(", ").join(sets)
                ),
                [*params, idp_id],
            )
        except psycopg.errors.UniqueViolation:
            raise _directory_taken() from None
    after = await get_idp(conn, idp_id)
    assert after is not None  # noqa: S101 - row was locked above
    return before, after


async def change_idp_status(
    conn: Connection,
    tenant: Row,
    idp_id: UUID,
    expected_version: int,
    change: IdentityProviderStatusChange,
) -> tuple[Row, Row, RevocationCounts]:
    """Lifecycle transition. Disabling/retiring an ACTIVE IdP revokes its sessions."""
    before = await get_idp(conn, idp_id, for_update=True)
    if before is None:
        raise ApiError(404, "IDENTITY_PROVIDER_NOT_FOUND", "The identity provider was not found.")
    if before["version"] != expected_version:
        raise precondition_failed()
    current = IdpStatus(before["status"])
    if change.status not in IDP_TRANSITIONS[current]:
        raise ApiError(
            409,
            "INVALID_IDENTITY_PROVIDER_TRANSITION",
            f"An identity provider cannot move from {current.value} to {change.status.value}.",
        )
    if (
        change.status is IdpStatus.ACTIVE
        and before["app_ownership"] == "CUSTOMER_APP"
        and before["credential_status"] in {"EXPIRED", "INVALID"}
    ):
        raise ApiError(
            409,
            "IDENTITY_PROVIDER_CREDENTIAL_UNUSABLE",
            f"The customer app's credential was last observed as {before['credential_status']}. "
            "Update the secret in Azure Key Vault (or the reference) before activating.",
        )
    leaving_active = current is IdpStatus.ACTIVE
    if leaving_active and tenant["is_platform_tenant"]:
        raise ApiError(
            409,
            "PLATFORM_IDP_PROTECTED",
            "The platform tenant's active identity provider cannot be disabled or retired; "
            "administrators would be locked out.",
        )
    counts = RevocationCounts()
    if change.replace_active:
        replaced = await (
            await conn.execute(
                "SELECT id FROM central_iam.identity_providers "
                "WHERE status = 'ACTIVE' AND id <> %s FOR UPDATE",
                (idp_id,),
            )
        ).fetchone()
        if replaced is not None:
            await conn.execute(
                "UPDATE central_iam.identity_providers SET status = 'DISABLED' WHERE id = %s",
                (replaced["id"],),
            )
            counts = await revoke_sessions(
                conn,
                tenant_id=tenant["id"],
                identity_provider_id=replaced["id"],
                reason="identity_provider_replaced",
            )
    try:
        await conn.execute(
            "UPDATE central_iam.identity_providers SET status = %s WHERE id = %s",
            (change.status.value, idp_id),
        )
    except psycopg.errors.UniqueViolation:
        raise ApiError(
            409,
            "ANOTHER_IDENTITY_PROVIDER_ACTIVE",
            "The tenant already has an active identity provider; disable it first, or "
            "activate with replace_active to swap them in one step.",
        ) from None
    if leaving_active:
        counts = await revoke_sessions(
            conn,
            tenant_id=tenant["id"],
            identity_provider_id=idp_id,
            reason=f"identity_provider_{change.status.value.lower()}",
        )
    after = await get_idp(conn, idp_id)
    assert after is not None  # noqa: S101 - row was locked above
    return before, after, counts


async def credentials_needing_attention(conn: Connection, within_days: int) -> list[Row]:
    """Customer-app IdPs in the tenant in context whose credential is not known to be
    healthy, or whose observed expiry falls within ``within_days``."""
    return await (
        await conn.execute(
            "SELECT p.tenant_id, t.tenant_key, p.id AS identity_provider_id, p.provider_name, "
            "       p.status AS identity_provider_status, p.credential_status, "
            "       p.credential_expires_at, p.credential_checked_at, p.credential_check_code "
            "  FROM central_iam.identity_providers p "
            "  JOIN central_iam.tenants t ON t.id = p.tenant_id "
            " WHERE p.app_ownership = 'CUSTOMER_APP' AND p.status <> 'RETIRED' "
            "   AND (p.credential_status <> 'OK' "
            "        OR p.credential_expires_at <= now() + make_interval(days => %s)) "
            " ORDER BY p.credential_expires_at NULLS FIRST",
            (within_days,),
        )
    ).fetchall()


# ---------------------------------------------------------------- memberships

_MEMBERSHIP_SELECT = sql.SQL(
    "SELECT m.id, m.tenant_id, m.principal_id, p.status AS principal_status, m.membership_type, "
    "m.source, m.status, m.joined_at, m.expires_at, m.created_at, m.updated_at, m.version, "
    "e.subject AS oid, e.identity_provider_id, e.display_name, e.email, e.last_authenticated_at "
    "FROM central_iam.tenant_memberships m "
    "JOIN central_iam.principals p ON p.id = m.principal_id "
    "LEFT JOIN central_iam.external_identities e "
    "  ON e.tenant_id = m.tenant_id AND e.principal_id = m.principal_id"
)


async def get_membership(conn: Connection, membership_id: UUID) -> Row | None:
    """One membership of the tenant in context, with its identity link."""
    query = sql.SQL("{} WHERE m.id = %s").format(_MEMBERSHIP_SELECT)
    return await (await conn.execute(query, (membership_id,))).fetchone()


async def list_memberships(
    conn: Connection,
    *,
    status: MembershipStatus | None,
    membership_type: MembershipType | None,
    oid: UUID | None,
    limit: int,
    cursor: str | None,
) -> tuple[list[Row], str | None]:
    """Keyset-paginated by creation time."""
    where: list[sql.Composable] = [sql.SQL("true")]
    params: list[Any] = []
    if status is not None:
        where.append(sql.SQL("m.status = %s"))
        params.append(status.value)
    if membership_type is not None:
        where.append(sql.SQL("m.membership_type = %s"))
        params.append(membership_type.value)
    if oid is not None:
        where.append(sql.SQL("e.subject = %s"))
        params.append(str(oid))
    if cursor is not None:
        value, last_id = decode_cursor(cursor)
        where.append(sql.SQL("(m.created_at, m.id) > (%s::timestamptz, %s)"))
        params.extend([value, last_id])
    query = sql.SQL("{} WHERE {} ORDER BY m.created_at, m.id LIMIT %s").format(
        _MEMBERSHIP_SELECT, sql.SQL(" AND ").join(where)
    )
    rows = await (await conn.execute(query, [*params, limit + 1])).fetchall()
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = encode_cursor(rows[-1]["created_at"], rows[-1]["id"])
    return rows, next_cursor


async def _provisioning_idp(conn: Connection, explicit_id: UUID | None) -> Row:
    """The IdP new memberships link to: the one named, else the ACTIVE one, else the
    only non-retired one."""
    if explicit_id is not None:
        row = await (
            await conn.execute(
                "SELECT id, issuer, status FROM central_iam.identity_providers "
                "WHERE id = %s AND status <> 'RETIRED'",
                (explicit_id,),
            )
        ).fetchone()
        if row is None:
            raise ApiError(
                409,
                "NO_IDENTITY_PROVIDER",
                "The named identity provider does not exist or is retired.",
            )
        return row
    rows = await (
        await conn.execute(
            "SELECT id, issuer, status FROM central_iam.identity_providers "
            "WHERE status <> 'RETIRED' ORDER BY (status = 'ACTIVE') DESC, created_at"
        )
    ).fetchall()
    if not rows:
        raise ApiError(
            409, "NO_IDENTITY_PROVIDER", "Configure an identity provider before adding members."
        )
    if rows[0]["status"] != "ACTIVE" and len(rows) > 1:
        raise ApiError(
            409,
            "IDENTITY_PROVIDER_AMBIGUOUS",
            "Several identity providers are configured and none is active; activate one first.",
        )
    return rows[0]


async def _guests_allowed(conn: Connection) -> bool:
    row = await (
        await conn.execute(
            "SELECT (policy_config->>'allow_guest_users')::boolean AS allowed "
            "FROM central_iam.tenant_policies WHERE status = 'ACTIVE'"
        )
    ).fetchone()
    return bool(row and row["allowed"])


async def create_memberships(
    conn: Connection,
    tenant_id: UUID,
    items: list[MembershipCreate],
    *,
    identity_provider_id: UUID | None = None,
) -> list[Row]:
    """Pre-provision members atomically: every item is created, or none is.

    Raises:
        ApiError: 409 if any oid is already linked, guests are not allowed, or
            there is no identity provider to link to.
    """
    named = {i.identity_provider_id for i in items if i.identity_provider_id} | (
        {identity_provider_id} if identity_provider_id else set()
    )
    if len(named) > 1:
        raise ApiError(
            422, "MIXED_IDENTITY_PROVIDERS", "All members in one request must use the same IdP."
        )
    idp = await _provisioning_idp(conn, next(iter(named), None))
    if any(i.membership_type is MembershipType.GUEST for i in items) and not await _guests_allowed(
        conn
    ):
        raise ApiError(
            409, "GUESTS_NOT_ALLOWED", "The tenant's active policy does not allow guest users."
        )
    existing = await (
        await conn.execute(
            "SELECT subject FROM central_iam.external_identities "
            "WHERE issuer = %s AND subject = ANY(%s)",
            (idp["issuer"], [str(i.oid) for i in items]),
        )
    ).fetchall()
    if existing:
        taken = ", ".join(sorted(r["subject"] for r in existing))
        raise ApiError(409, "MEMBERSHIP_EXISTS", f"Already provisioned: {taken}.")

    membership_ids: list[UUID] = []
    try:
        for item in items:
            principal_id, membership_id = uuid4(), uuid4()
            await conn.execute(
                "INSERT INTO central_iam.principals (id, principal_type) VALUES (%s, 'HUMAN')",
                (principal_id,),
            )
            await conn.execute(
                "INSERT INTO central_iam.external_identities "
                "(tenant_id, identity_provider_id, principal_id, issuer, subject, is_guest, "
                " display_name, email) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    tenant_id,
                    idp["id"],
                    principal_id,
                    idp["issuer"],
                    str(item.oid),
                    item.membership_type is MembershipType.GUEST,
                    item.display_name,
                    item.email,
                ),
            )
            await conn.execute(
                "INSERT INTO central_iam.tenant_memberships "
                "(id, tenant_id, principal_id, membership_type, source, status, expires_at) "
                "VALUES (%s, %s, %s, %s, 'PREPROVISIONED', 'ACTIVE', %s)",
                (
                    membership_id,
                    tenant_id,
                    principal_id,
                    item.membership_type.value,
                    item.expires_at,
                ),
            )
            membership_ids.append(membership_id)
    except psycopg.errors.UniqueViolation:
        # A concurrent request provisioned the same oid between the check and the insert.
        raise ApiError(
            409, "MEMBERSHIP_EXISTS", "One or more users are already provisioned."
        ) from None
    query = sql.SQL("{} WHERE m.id = ANY(%s) ORDER BY m.created_at, m.id").format(
        _MEMBERSHIP_SELECT
    )
    return await (await conn.execute(query, (membership_ids,))).fetchall()


async def update_membership(
    conn: Connection, membership_id: UUID, expected_version: int, data: MembershipUpdate
) -> tuple[Row, Row]:
    """Change expiry or display attributes. Returns (before, after)."""
    await conn.execute(
        "SELECT 1 FROM central_iam.tenant_memberships WHERE id = %s FOR UPDATE", (membership_id,)
    )
    before = await get_membership(conn, membership_id)
    if before is None:
        raise ApiError(404, "MEMBERSHIP_NOT_FOUND", "The membership was not found.")
    if before["version"] != expected_version:
        raise precondition_failed()
    if before["status"] == MembershipStatus.REVOKED:
        raise ApiError(409, "MEMBERSHIP_REVOKED", "A revoked membership is read-only.")
    if "expires_at" in data.model_fields_set:
        await conn.execute(
            "UPDATE central_iam.tenant_memberships SET expires_at = %s WHERE id = %s",
            (data.expires_at, membership_id),
        )
    else:
        # Bump the version so the ETag reflects the identity-attribute change.
        await conn.execute(
            "UPDATE central_iam.tenant_memberships SET expires_at = expires_at WHERE id = %s",
            (membership_id,),
        )
    identity_sets: list[sql.Composable] = []
    identity_params: list[Any] = []
    for field in ("display_name", "email"):
        if field in data.model_fields_set:
            identity_sets.append(sql.SQL("{} = %s").format(sql.Identifier(field)))
            identity_params.append(getattr(data, field))
    if identity_sets:
        await conn.execute(
            sql.SQL(
                "UPDATE central_iam.external_identities SET {} "
                "WHERE tenant_id = %s AND principal_id = %s"
            ).format(sql.SQL(", ").join(identity_sets)),
            [*identity_params, before["tenant_id"], before["principal_id"]],
        )
    after = await get_membership(conn, membership_id)
    assert after is not None  # noqa: S101 - row was locked above
    return before, after


async def change_membership_status(
    conn: Connection,
    tenant: Row,
    membership_id: UUID,
    expected_version: int,
    change: MembershipStatusChange,
    *,
    actor_principal_id: UUID,
) -> tuple[Row, Row, RevocationCounts]:
    """Suspend, revoke or reactivate. Leaving ACTIVE revokes the member's sessions."""
    await conn.execute(
        "SELECT 1 FROM central_iam.tenant_memberships WHERE id = %s FOR UPDATE", (membership_id,)
    )
    before = await get_membership(conn, membership_id)
    if before is None:
        raise ApiError(404, "MEMBERSHIP_NOT_FOUND", "The membership was not found.")
    if before["version"] != expected_version:
        raise precondition_failed()
    if before["principal_id"] == actor_principal_id:
        raise ApiError(
            409,
            "CANNOT_CHANGE_OWN_MEMBERSHIP",
            "Administrators cannot change their own membership.",
        )
    current = MembershipStatus(before["status"])
    if change.status not in MEMBERSHIP_TRANSITIONS[current]:
        raise ApiError(
            409,
            "INVALID_MEMBERSHIP_TRANSITION",
            f"A membership cannot move from {current.value} to {change.status.value}.",
        )
    if change.status is not MembershipStatus.ACTIVE and tenant["is_platform_tenant"]:
        roles = await (
            await conn.execute(
                "SELECT 1 FROM central_iam.platform_admin_assignments "
                "WHERE principal_id = %s AND status IN ('PENDING', 'ACTIVE')",
                (before["principal_id"],),
            )
        ).fetchone()
        if roles is not None:
            raise ApiError(
                409,
                "ADMIN_ROLES_ASSIGNED",
                "Revoke this administrator's platform roles before suspending or revoking "
                "their membership.",
            )
    if (
        change.status is MembershipStatus.ACTIVE
        and before["expires_at"] is not None
        and before["expires_at"] <= (await _now(conn))
    ):
        raise ApiError(
            409,
            "MEMBERSHIP_EXPIRY_PASSED",
            "Set a future expires_at (or clear it) before reactivating.",
        )

    await conn.execute(
        "UPDATE central_iam.tenant_memberships SET status = %s, status_reason = %s, "
        "suspended_at = CASE WHEN %s = 'SUSPENDED' THEN now() ELSE NULL END, "
        "revoked_at = CASE WHEN %s = 'REVOKED' THEN now() ELSE revoked_at END "
        "WHERE id = %s",
        (
            change.status.value,
            change.reason,
            change.status.value,
            change.status.value,
            membership_id,
        ),
    )
    counts = RevocationCounts()
    if current is MembershipStatus.ACTIVE:
        counts = await revoke_sessions(
            conn,
            tenant_id=tenant["id"],
            principal_id=before["principal_id"],
            reason=f"membership_{change.status.value.lower()}",
        )
    after = await get_membership(conn, membership_id)
    assert after is not None  # noqa: S101 - row was locked above
    return before, after, counts


async def _now(conn: Connection) -> Any:
    row = await (await conn.execute("SELECT now() AS now")).fetchone()
    assert row is not None  # noqa: S101 - scalar query
    return row["now"]
