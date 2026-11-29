"""Entra callback logic (SDD §4.3-4.4, §5; ADR-019, ADR-020, ADR-022, ADR-036).

* Exchange the code at the tenant's Entra token endpoint (PKCE, client secret
  from the secret resolver; one re-read after ``invalid_client``).
* Map the validated identity by (issuer, ``oid``) to a principal and membership,
  per the tenant's membership mode and guest policy.
* Derive the assurance level from evidence only.
"""

import logging
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

import httpx

from app.core.database import Connection
from app.core.secret_resolver import SecretResolver
from app.domains.federation.entra import EntraIdentity
from app.security.assurance import AssuranceLevel

logger = logging.getLogger(__name__)

TOKEN_RESPONSE_MAX_BYTES = 256 * 1024


class EntraCodeError(Exception):
    """The code could not be redeemed. ``code`` is a stable reason for logs and events."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


async def redeem_code(
    http: httpx.AsyncClient,
    resolver: SecretResolver,
    *,
    token_endpoint: str,
    client_id: str,
    secret_reference: str,
    code: str,
    redirect_uri: str,
    code_verifier: str,
) -> str:
    """Redeem the authorization code at Entra; return the ID token.

    Raises:
        EntraCodeError: The exchange failed (after one secret re-read on invalid_client).
    """
    for attempt in (1, 2):
        secret = await resolver.resolve(secret_reference)
        try:
            response = await http.post(
                token_endpoint,
                data={
                    "client_id": client_id,
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": code_verifier,
                    "client_secret": secret.value.get_secret_value(),
                },
                headers={"Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise EntraCodeError(f"unreachable:{type(exc).__name__}") from None
        if len(response.content) > TOKEN_RESPONSE_MAX_BYTES:
            raise EntraCodeError("response_too_large")
        try:
            body: dict[str, Any] = response.json()
        except ValueError:
            raise EntraCodeError("invalid_response") from None
        if response.status_code == httpx.codes.OK and isinstance(body.get("id_token"), str):
            return str(body["id_token"])
        error = str(body.get("error", "error"))[:64]
        if error == "invalid_client" and attempt == 1:
            # ADR-036: the secret may have been rotated in place; re-read it once.
            logger.warning("Entra rejected the client secret; re-reading it once")
            resolver.invalidate(secret_reference)
            continue
        raise EntraCodeError(error)
    raise EntraCodeError("invalid_client")


# ---------------------------------------------------------------- assurance (ADR-022)


def assurance_level(identity: EntraIdentity, context_map: dict[str, Any]) -> AssuranceLevel:
    """The level proven by the ID token.

    A validated ID token proves at least single-factor authentication. Higher
    levels come **only** from a Conditional Access context the IdP maps
    (``acrs``); MFA is never inferred, and ``amr`` is not used until the Sprint 2
    verification gate confirms its mapping.
    """
    level = AssuranceLevel.SINGLE_FACTOR
    for context in identity.acrs:
        mapped = context_map.get(context)
        if isinstance(mapped, str) and mapped in AssuranceLevel.__members__:
            level = max(level, AssuranceLevel[mapped])
    return level


def required_level(minimum: str) -> AssuranceLevel:
    """The tenant policy's minimum (unknown values fail closed to the strongest)."""
    return AssuranceLevel.__members__.get(minimum, AssuranceLevel.PHISHING_RESISTANT_MFA)


def context_for(required: AssuranceLevel, context_map: dict[str, Any]) -> str | None:
    """The Conditional Access context to request so Entra proves ``required``:
    the weakest mapped context that is still strong enough."""
    candidates = [
        (AssuranceLevel[level], context)
        for context, level in context_map.items()
        if isinstance(level, str)
        and level in AssuranceLevel.__members__
        and AssuranceLevel[level] >= required
    ]
    return min(candidates)[1] if candidates else None


# ---------------------------------------------------------------- membership (ADR-019/020)


@dataclass(frozen=True, slots=True)
class SignedInUser:
    """Who signed in, after every membership check passed."""

    principal_id: UUID
    membership_id: UUID
    jit_created: bool


@dataclass(frozen=True, slots=True)
class Denied:
    """Sign-in refused; ``code`` is the stable reason (logged and in the auth event)."""

    code: str
    principal_id: UUID | None = None


async def map_identity(
    conn: Connection,
    *,
    tenant_id: UUID,
    identity_provider_id: UUID,
    identity: EntraIdentity,
    policy: dict[str, Any],
    application_id: UUID,
) -> SignedInUser | Denied:
    """Resolve (issuer, ``oid``) to a principal and active membership in this tenant.

    Runs in the tenant's transaction. Never looks anyone up by email, UPN, name or
    ``sub`` (ADR-019). Only ``JIT_APP_ROLE`` tenants create memberships, and only
    when the required Entra app role is present (ADR-020).
    """
    if identity.is_guest and not policy.get("allow_guest_users", False):
        return Denied("guest_not_allowed")
    row = await (
        await conn.execute(
            "SELECT x.principal_id, p.status AS principal_status, p.principal_type, "
            "m.id AS membership_id, m.status AS membership_status, m.membership_type, "
            "(m.expires_at IS NOT NULL AND m.expires_at <= now()) AS membership_expired "
            "FROM central_iam.external_identities x "
            "JOIN central_iam.principals p ON p.id = x.principal_id "
            "LEFT JOIN central_iam.tenant_memberships m ON m.principal_id = x.principal_id "
            "WHERE x.issuer = %s AND x.subject = %s FOR UPDATE OF x",
            (identity.issuer, str(identity.oid)),
        )
    ).fetchone()
    jit = policy.get("membership_mode") == "JIT_APP_ROLE"
    required_role = policy.get("jit_required_app_role")
    has_role = isinstance(required_role, str) and required_role in identity.roles
    if row is None:
        if not jit:
            return Denied("unknown_user")  # PREPROVISIONED: authentication never creates access
        if not has_role:
            return Denied("missing_app_role")
        return await _jit_create(conn, tenant_id, identity_provider_id, identity)
    return await _existing_user(
        conn, row, identity, application_id, jit_without_role=jit and not has_role
    )


async def _existing_user(
    conn: Connection,
    row: dict[str, Any],
    identity: EntraIdentity,
    application_id: UUID,
    *,
    jit_without_role: bool,
) -> SignedInUser | Denied:
    principal_id: UUID = row["principal_id"]
    if row["principal_type"] != "HUMAN" or row["principal_status"] != "ACTIVE":
        return Denied("principal_inactive", principal_id)
    if row["membership_id"] is None:
        return Denied("no_membership", principal_id)
    if jit_without_role:
        # ADR-020: the app role is re-checked at every sign-in; without it, suspend.
        await conn.execute(
            "UPDATE central_iam.tenant_memberships SET status = 'SUSPENDED', suspended_at = now(), "
            "status_reason = 'jit_app_role_removed' WHERE id = %s AND status = 'ACTIVE'",
            (row["membership_id"],),
        )
        return Denied("missing_app_role", principal_id)
    if row["membership_status"] != "ACTIVE" or row["membership_expired"]:
        return Denied("membership_inactive", principal_id)
    if not await assigned_if_required(conn, application_id, row["membership_id"]):
        return Denied("not_assigned", principal_id)
    await conn.execute(
        "UPDATE central_iam.external_identities SET last_authenticated_at = now(), "
        "provider_sub = %s, is_guest = %s, display_name = %s, email = %s "
        "WHERE issuer = %s AND subject = %s",
        (
            identity.sub,
            identity.is_guest,
            identity.name,
            identity.email,
            identity.issuer,
            str(identity.oid),
        ),
    )
    return SignedInUser(principal_id, row["membership_id"], jit_created=False)


async def assigned_if_required(conn: Connection, application_id: UUID, membership_id: UUID) -> bool:
    """True unless the app requires assignment and this membership has none (ADR-030)."""
    row = await (
        await conn.execute(
            "SELECT NOT a.assignment_required OR EXISTS ("
            "  SELECT 1 FROM central_iam.application_user_assignments u "
            "  WHERE u.application_id = a.application_id AND u.membership_id = %s "
            "  AND u.status = 'ACTIVE') AS ok "
            "FROM central_iam.application_tenant_access a WHERE a.application_id = %s",
            (membership_id, application_id),
        )
    ).fetchone()
    return bool(row and row["ok"])


async def _jit_create(
    conn: Connection, tenant_id: UUID, identity_provider_id: UUID, identity: EntraIdentity
) -> SignedInUser:
    """Create principal, external identity and JIT membership (ADR-020)."""
    principal_id, membership_id = uuid4(), uuid4()
    await conn.execute("INSERT INTO central_iam.principals (id) VALUES (%s)", (principal_id,))
    await conn.execute(
        "INSERT INTO central_iam.external_identities (tenant_id, identity_provider_id, "
        "principal_id, issuer, subject, provider_sub, is_guest, display_name, email, "
        "last_authenticated_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, now())",
        (
            tenant_id,
            identity_provider_id,
            principal_id,
            identity.issuer,
            str(identity.oid),
            identity.sub,
            identity.is_guest,
            identity.name,
            identity.email,
        ),
    )
    await conn.execute(
        "INSERT INTO central_iam.tenant_memberships (id, tenant_id, principal_id, "
        "membership_type, source) VALUES (%s, %s, %s, %s, 'JIT')",
        (membership_id, tenant_id, principal_id, "GUEST" if identity.is_guest else "STANDARD"),
    )
    return SignedInUser(principal_id, membership_id, jit_created=True)
