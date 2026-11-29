"""Central IAM browser SSO sessions (ADR-016; SDD §5.3, §8.1).

* The browser holds ``__Host-iam_sso``: 256 random bits. PostgreSQL stores only
  its SHA-256 digest; the value is rotated on every authentication and step-up.
* One cookie, so one SSO session per browser. Signing in as someone else in the
  same tenant revokes the previous session; signing in to another tenant leaves
  it to expire (its refresh families keep their own lifetimes).
* Reuse re-checks the session, the identity provider, principal, membership and
  assignment, then assurance and freshness (``max_age``). Freshness counts only
  when ``auth_time`` was proven (migration 015).
"""

import hashlib
import secrets
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from app.core.database import Connection
from app.domains.federation.entra import EntraIdentity
from app.domains.sessions.revocation import revoke_sessions
from app.protocol.callback import SignedInUser, assigned_if_required
from app.security.assurance import AssuranceLevel

SSO_COOKIE = "__Host-iam_sso"
CLOCK_SKEW_SECONDS = 60
DEFAULT_IDLE_SECONDS = 7200
DEFAULT_ABSOLUTE_SECONDS = 43200
MAX_IDLE_SECONDS = 28800  # platform maximums, SDD §7.3.1
MAX_ABSOLUTE_SECONDS = 86400


class AuthTimeSource(StrEnum):
    """How ``auth_time`` was established. Only the first two prove freshness."""

    UPSTREAM_CLAIM = "UPSTREAM_CLAIM"
    FORCED_REAUTH = "FORCED_REAUTH"
    TOKEN_ISSUED = "TOKEN_ISSUED"  # noqa: S105 - an enum label, not a credential


def cookie_digest(value: str) -> bytes:
    """SHA-256 of the cookie value: the only form that is stored."""
    return hashlib.sha256(value.encode()).digest()


def forces_reauthentication(record: dict[str, Any]) -> bool:
    """Whether this transaction sends ``prompt=login`` upstream (SDD §5.3).

    Central IAM forces it for ``prompt=login`` and for any ``max_age``: the
    request only goes upstream when the SSO session could not satisfy it.
    """
    return record.get("prompt") == "login" or record.get("max_age") is not None


def authentication_time(
    identity: EntraIdentity, record: dict[str, Any], now: int
) -> tuple[int, AuthTimeSource]:
    """``auth_time`` for a completed upstream sign-in, and how it was established."""
    if identity.auth_time is not None:
        return identity.auth_time, AuthTimeSource.UPSTREAM_CLAIM
    if (
        forces_reauthentication(record)
        and identity.issued_at >= int(record["created_at"]) - CLOCK_SKEW_SECONDS
    ):
        return now, AuthTimeSource.FORCED_REAUTH
    return identity.issued_at, AuthTimeSource.TOKEN_ISSUED


def satisfies_max_age(
    max_age: int | None, auth_time: int, source: AuthTimeSource, now: int
) -> bool:
    """``max_age`` is met only by a proven ``auth_time`` that is recent enough."""
    if max_age is None:
        return True
    if source is AuthTimeSource.TOKEN_ISSUED:
        return False
    return now - auth_time <= max_age + CLOCK_SKEW_SECONDS


def lifetimes(policy: dict[str, Any]) -> tuple[int, int]:
    """(idle, absolute) seconds from tenant policy, within platform maximums."""
    idle = int(policy.get("sso_idle_seconds", DEFAULT_IDLE_SECONDS))
    absolute = int(policy.get("sso_absolute_seconds", DEFAULT_ABSOLUTE_SECONDS))
    absolute = min(absolute, MAX_ABSOLUTE_SECONDS)
    return min(idle, MAX_IDLE_SECONDS, absolute), absolute


# ---------------------------------------------------------------- creation and step-up


@dataclass(frozen=True, slots=True)
class Authentication:
    """What a completed upstream sign-in proved."""

    identity_provider_id: UUID
    level: AssuranceLevel
    auth_time: int
    auth_time_source: AuthTimeSource
    acrs: tuple[str, ...]
    amr: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Established:
    """The session after sign-in: the new cookie value (set it, never log it)."""

    session_id: UUID
    sid: str
    cookie: str
    max_age_seconds: int
    rotated: bool


async def establish_session(
    conn: Connection,
    *,
    tenant_id: UUID,
    user: SignedInUser,
    authn: Authentication,
    policy: dict[str, Any],
    presented_cookie: str | None,
) -> Established:
    """Create the SSO session, or rotate the browser's current one on re-authentication.

    Runs in the tenant's transaction (RLS hides other tenants' sessions). The
    browser's session is kept, with a new cookie, only when it belongs to the
    same principal, membership and identity provider; another user's is revoked.
    """
    idle, absolute = lifetimes(policy)
    cookie = secrets.token_urlsafe(32)
    if presented_cookie:
        current = await (
            await conn.execute(
                "SELECT id, sid, principal_id, membership_id, identity_provider_id, "
                "GREATEST(1, EXTRACT(EPOCH FROM absolute_expires_at - now()))::int AS remaining "
                "FROM central_iam.sso_sessions WHERE cookie_digest = %s AND status = 'ACTIVE' "
                "AND idle_expires_at > now() AND absolute_expires_at > now() FOR UPDATE",
                (cookie_digest(presented_cookie),),
            )
        ).fetchone()
        if current is not None:
            same = (current["principal_id"], current["membership_id"]) == (
                user.principal_id,
                user.membership_id,
            ) and current["identity_provider_id"] == authn.identity_provider_id
            if same:
                await _rotate(conn, current["id"], cookie, authn, idle)
                return Established(
                    current["id"], current["sid"], cookie, current["remaining"], rotated=True
                )
            await revoke_sessions(
                conn,
                tenant_id=tenant_id,
                reason="replaced_by_another_sign_in",
                sso_session_id=current["id"],
            )
    session_id, sid = uuid4(), secrets.token_urlsafe(32)
    await conn.execute(
        "INSERT INTO central_iam.sso_sessions (id, tenant_id, principal_id, membership_id, "
        "identity_provider_id, sid, cookie_digest, authenticated_at, auth_time, auth_time_source, "
        "assurance_level, acr, amr, authn_context, last_seen_at, idle_expires_at, "
        "absolute_expires_at) VALUES (%s, %s, %s, %s, %s, %s, %s, now(), to_timestamp(%s), %s, "
        "%s, %s, %s, %s, now(), now() + make_interval(secs => %s), "
        "now() + make_interval(secs => %s))",
        (
            session_id,
            tenant_id,
            user.principal_id,
            user.membership_id,
            authn.identity_provider_id,
            sid,
            cookie_digest(cookie),
            authn.auth_time,
            authn.auth_time_source.value,
            authn.level.name,
            authn.level.acr,
            list(authn.amr),
            list(authn.acrs),
            idle,
            absolute,
        ),
    )
    return Established(session_id, sid, cookie, absolute, rotated=False)


async def _rotate(
    conn: Connection, session_id: UUID, cookie: str, authn: Authentication, idle: int
) -> None:
    """Step-up / re-authentication: new cookie and the new authentication's evidence."""
    await conn.execute(
        "UPDATE central_iam.sso_sessions SET cookie_digest = %s, auth_time = to_timestamp(%s), "
        "auth_time_source = %s, assurance_level = %s, acr = %s, amr = %s, authn_context = %s, "
        "last_seen_at = now(), "
        "idle_expires_at = LEAST(now() + make_interval(secs => %s), absolute_expires_at) "
        "WHERE id = %s",
        (
            cookie_digest(cookie),
            authn.auth_time,
            authn.auth_time_source.value,
            authn.level.name,
            authn.level.acr,
            list(authn.amr),
            list(authn.acrs),
            idle,
            session_id,
        ),
    )


# ---------------------------------------------------------------- reuse


class ReuseRefusal(StrEnum):
    """Why the SSO session can't satisfy this request, mapped to the next action."""

    LOGIN = "login_required"  # absent, expired, stale, or a different directory
    STEP_UP = "interaction_required"  # valid, but the assurance is too low
    DENIED = "access_denied"  # the user no longer has access


@dataclass(frozen=True, slots=True)
class ReusedSession:
    """An SSO session that satisfies the request."""

    session_id: UUID
    sid: str
    principal_id: UUID
    membership_id: UUID
    level: AssuranceLevel
    display_name: str | None
    email: str | None
    is_guest: bool


@dataclass(frozen=True, slots=True)
class Refused:
    """Reuse refused; ``code`` is the stable reason for the auth event."""

    action: ReuseRefusal
    code: str
    principal_id: UUID | None = None


async def resolve_session_tenant(conn: Connection, cookie: str) -> UUID | None:
    """The tenant of the browser's ACTIVE SSO session (before any tenant context)."""
    row = await (
        await conn.execute(
            "SELECT tenant_id FROM central_iam.resolve_tenant_by_sso_cookie(%s)",
            (cookie_digest(cookie),),
        )
    ).fetchone()
    return UUID(str(row["tenant_id"])) if row is not None else None


async def evaluate_reuse(  # noqa: PLR0911 - one return per refusal reason
    conn: Connection,
    *,
    cookie: str,
    application_id: UUID,
    identity_provider_id: UUID,
    required: AssuranceLevel,
    max_age: int | None,
    now: int,
) -> ReusedSession | Refused:
    """Decide whether the browser's SSO session satisfies this request (ADR-016).

    Runs in the tenant's transaction, so a session from another tenant is simply
    not found. On success the idle expiry slides (never past the absolute expiry).
    """
    row = await (
        await conn.execute(
            "SELECT s.id, s.sid, s.principal_id, s.membership_id, s.identity_provider_id, "
            "s.assurance_level, EXTRACT(EPOCH FROM s.auth_time)::bigint AS auth_time, "
            "s.auth_time_source, p.status AS principal_status, m.status AS membership_status, "
            "(m.expires_at IS NOT NULL AND m.expires_at <= now()) AS membership_expired, "
            "x.display_name, x.email, x.is_guest, "
            "(SELECT policy_config FROM central_iam.tenant_policies "
            "  WHERE status = 'ACTIVE' LIMIT 1) AS policy "
            "FROM central_iam.sso_sessions s "
            "JOIN central_iam.principals p ON p.id = s.principal_id "
            "JOIN central_iam.tenant_memberships m ON m.id = s.membership_id "
            "LEFT JOIN central_iam.external_identities x ON x.principal_id = s.principal_id "
            "  AND x.identity_provider_id = s.identity_provider_id "
            "WHERE s.cookie_digest = %s AND s.status = 'ACTIVE' "
            "AND s.idle_expires_at > now() AND s.absolute_expires_at > now() FOR UPDATE OF s",
            (cookie_digest(cookie),),
        )
    ).fetchone()
    if row is None:
        return Refused(ReuseRefusal.LOGIN, "no_session")
    principal_id: UUID = row["principal_id"]
    if row["identity_provider_id"] != identity_provider_id:
        return Refused(ReuseRefusal.LOGIN, "identity_provider_changed", principal_id)
    if row["principal_status"] != "ACTIVE":
        return Refused(ReuseRefusal.DENIED, "principal_inactive", principal_id)
    if row["membership_status"] != "ACTIVE" or row["membership_expired"]:
        return Refused(ReuseRefusal.DENIED, "membership_inactive", principal_id)
    if row["is_guest"] is None:  # no external identity behind the session: fail closed
        return Refused(ReuseRefusal.DENIED, "identity_missing", principal_id)
    policy = dict(row["policy"] or {})
    if row["is_guest"] and not policy.get("allow_guest_users", False):
        return Refused(ReuseRefusal.DENIED, "guest_not_allowed", principal_id)
    if not await assigned_if_required(conn, application_id, row["membership_id"]):
        return Refused(ReuseRefusal.DENIED, "not_assigned", principal_id)
    level = AssuranceLevel.__members__.get(row["assurance_level"], AssuranceLevel.UNKNOWN)
    if level < required:
        return Refused(ReuseRefusal.STEP_UP, "insufficient_assurance", principal_id)
    if not satisfies_max_age(
        max_age, int(row["auth_time"]), AuthTimeSource(row["auth_time_source"]), now
    ):
        return Refused(ReuseRefusal.LOGIN, "stale_authentication", principal_id)
    idle, _ = lifetimes(policy)
    await conn.execute(
        "UPDATE central_iam.sso_sessions SET last_seen_at = now(), "
        "idle_expires_at = LEAST(now() + make_interval(secs => %s), absolute_expires_at) "
        "WHERE id = %s",
        (idle, row["id"]),
    )
    return ReusedSession(
        session_id=row["id"],
        sid=row["sid"],
        principal_id=principal_id,
        membership_id=row["membership_id"],
        level=level,
        display_name=row["display_name"],
        email=row["email"],
        is_guest=row["is_guest"],
    )
