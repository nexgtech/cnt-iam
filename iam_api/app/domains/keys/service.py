"""Signing-key lifecycle (ADR-024). Platform transaction; every transition is also
written to the append-only ``key_rotation_events``.

The DDL enforces RS256/RSA >= 3072, no private JWK members, one ACTIVE key and the
24-hour publish lead; these functions check the same rules first for clear errors.
"""

import re
from typing import Any
from uuid import UUID

import jwt
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from app.core.database import Connection
from app.core.errors import ApiError
from app.domains.applications.jwk import thumbprint
from app.domains.keys.models import PUBLISH_LEAD, RETIRING_OVERLAP, KeyRegistration
from app.domains.sessions.revocation import RevocationCounts, revoke_sessions
from app.security.keys import DEV_KEY_REFERENCE_PREFIX, load_public_jwk

Row = dict[str, Any]

KEY_AUDIT_FIELDS = (
    "kid",
    "key_reference",
    "public_key_thumbprint",
    "status",
    "published_at",
    "activated_at",
    "retired_at",
    "compromised_at",
    "version",
)
_COLUMNS = sql.SQL(
    "id, kid, algorithm, key_size, key_reference, public_key_thumbprint, status, "
    "starts_with(key_reference, %s) AS dev_key, published_at, activated_at, retired_at, "
    "compromised_at, created_at, updated_at, version"
)
_KID = r"^[A-Za-z0-9._-]{1,255}$"


def _conflict(code: str, detail: str) -> ApiError:
    return ApiError(409, code, detail)


async def get_key(conn: Connection, key_id: UUID, *, for_update: bool = False) -> Row | None:
    """One key's metadata."""
    return await (
        await conn.execute(
            sql.SQL("SELECT {} FROM central_iam.signing_keys WHERE id = %s{}").format(
                _COLUMNS, sql.SQL(" FOR UPDATE") if for_update else sql.SQL("")
            ),
            (DEV_KEY_REFERENCE_PREFIX, key_id),
        )
    ).fetchone()


async def list_keys(conn: Connection) -> list[Row]:
    """All keys, newest first."""
    return await (
        await conn.execute(
            sql.SQL("SELECT {} FROM central_iam.signing_keys ORDER BY created_at DESC, id").format(
                _COLUMNS
            ),
            (DEV_KEY_REFERENCE_PREFIX,),
        )
    ).fetchall()


async def published_jwks(conn: Connection, *, include_dev_keys: bool) -> list[dict[str, Any]]:
    """Public JWKs for verification: PUBLISHED, ACTIVE and RETIRING keys (ADR-024)."""
    rows = await (
        await conn.execute(
            "SELECT kid, public_jwk, key_reference FROM central_iam.signing_keys "
            "WHERE status IN ('PUBLISHED', 'ACTIVE', 'RETIRING') AND algorithm = 'RS256' "
            "ORDER BY published_at, kid"
        )
    ).fetchall()
    keys = []
    for row in rows:
        if str(row["key_reference"]).startswith(DEV_KEY_REFERENCE_PREFIX) and not include_dev_keys:
            continue
        jwk = row["public_jwk"]
        keys.append(
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": row["kid"],
                "n": jwk["n"],
                "e": jwk["e"],
            }
        )
    return keys


async def _event(
    conn: Connection, key_id: UUID, event_type: str, actor: UUID, metadata: dict[str, Any]
) -> None:
    await conn.execute(
        "INSERT INTO central_iam.key_rotation_events "
        "(signing_key_id, event_type, actor_principal_id, actor_type, event_metadata) "
        "VALUES (%s, %s, %s, 'PLATFORM_ADMIN', %s)",
        (key_id, event_type, actor, Jsonb(metadata)),
    )


async def register(conn: Connection, data: KeyRegistration, actor: UUID) -> Row:
    """Record a Key Vault key version: GENERATED (not yet trusted).

    Raises:
        ApiError: 422 for a private, weak or malformed JWK; 409 for a duplicate kid.
    """
    raw = data.public_jwk
    if any(member in raw for member in ("d", "p", "q", "dp", "dq", "qi", "oth", "k")):
        raise ApiError(422, "INVALID_JWK", "Send only the public key; never private material.")
    kid = raw.get("kid")
    if not isinstance(kid, str) or not re.fullmatch(_KID, kid):
        raise ApiError(422, "INVALID_JWK", "The JWK needs a kid of A-Z a-z 0-9 . _ -")
    if raw.get("alg", "RS256") != "RS256" or raw.get("use", "sig") != "sig":
        raise ApiError(422, "INVALID_JWK", "Signing keys are RS256 with use 'sig' (ADR-024).")
    try:
        public_key = load_public_jwk(raw)
    except (ValueError, jwt.PyJWTError):
        raise ApiError(
            422, "INVALID_JWK", "The JWK must be an RSA public key of at least 3072 bits."
        ) from None
    canonical = {"kty": "RSA", "n": str(raw["n"]), "e": str(raw["e"])}
    try:
        cur = await conn.execute(
            "INSERT INTO central_iam.signing_keys (kid, key_size, key_reference, public_jwk, "
            "public_key_thumbprint) VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (kid, public_key.key_size, data.key_reference, Jsonb(canonical), thumbprint(canonical)),
        )
    except psycopg.errors.UniqueViolation:
        raise _conflict("KID_EXISTS", "A signing key with this kid already exists.") from None
    new = await cur.fetchone()
    assert new is not None  # noqa: S101 - INSERT ... RETURNING always yields a row
    await _event(conn, new["id"], "GENERATED", actor, {"reason": data.reason})
    row = await get_key(conn, new["id"])
    assert row is not None  # noqa: S101 - just written
    return row


async def _locked(conn: Connection, key_id: UUID) -> Row:
    row = await get_key(conn, key_id, for_update=True)
    if row is None:
        raise ApiError(404, "SIGNING_KEY_NOT_FOUND", "The signing key was not found.")
    return row


async def _set(conn: Connection, key_id: UUID, status: str, *, stamp: str | None = None) -> Row:
    """Set ``status`` and, optionally, one timestamp column to ``now()``."""
    if stamp is None:
        await conn.execute(
            "UPDATE central_iam.signing_keys SET status = %s WHERE id = %s", (status, key_id)
        )
    else:
        await conn.execute(
            sql.SQL(
                "UPDATE central_iam.signing_keys SET status = %s, {} = now() WHERE id = %s"
            ).format(sql.Identifier(stamp)),
            (status, key_id),
        )
    row = await get_key(conn, key_id)
    assert row is not None  # noqa: S101 - row was locked
    return row


async def publish(conn: Connection, key_id: UUID, actor: UUID, reason: str) -> tuple[Row, Row]:
    """GENERATED -> PUBLISHED: in JWKS and trusted for verification."""
    before = await _locked(conn, key_id)
    if before["status"] != "GENERATED":
        raise _conflict("INVALID_KEY_TRANSITION", "Only a GENERATED key can be published.")
    after = await _set(conn, key_id, "PUBLISHED", stamp="published_at")
    await _event(conn, key_id, "PUBLISHED", actor, {"reason": reason})
    return before, after


async def activate(
    conn: Connection, key_id: UUID, actor: UUID, reason: str, *, allow_dev_keys: bool
) -> tuple[Row, Row, Row | None]:
    """PUBLISHED -> ACTIVE, at least 24 h after publishing. The previous ACTIVE key
    becomes RETIRING in the same transaction (still trusted for verification).

    Returns:
        (before, after, the previous active key after the change, or None)
    """
    # Lock the current active key first, then the target, so concurrent activations queue.
    current = await (
        await conn.execute(
            "SELECT id FROM central_iam.signing_keys WHERE status = 'ACTIVE' FOR UPDATE"
        )
    ).fetchone()
    before = await _locked(conn, key_id)
    if before["status"] != "PUBLISHED":
        raise _conflict("INVALID_KEY_TRANSITION", "Only a PUBLISHED key can be activated.")
    if before["dev_key"] and not allow_dev_keys:
        raise _conflict("DEV_KEY_NOT_ALLOWED", "Development keys can only be used locally.")
    ready = await (
        await conn.execute(
            "SELECT %s::timestamptz + %s <= now() AS ok", (before["published_at"], PUBLISH_LEAD)
        )
    ).fetchone()
    if not (ready and ready["ok"]):
        raise _conflict(
            "KEY_NOT_READY",
            "A key must be published for at least 24 hours before it signs (ADR-024), so "
            "relying parties have fetched it.",
        )
    previous: Row | None = None
    if current is not None:
        previous = await _set(conn, current["id"], "RETIRING")
        await _event(conn, current["id"], "RETIRING", actor, {"replaced_by": str(key_id)})
    after = await _set(conn, key_id, "ACTIVE", stamp="activated_at")
    await _event(conn, key_id, "ACTIVATED", actor, {"reason": reason})
    return before, after, previous


async def retire(conn: Connection, key_id: UUID, actor: UUID, reason: str) -> tuple[Row, Row]:
    """Abandon an unused key (GENERATED/PUBLISHED), or retire a RETIRING key after the
    24-hour overlap. The ACTIVE key can't be retired: activate a replacement first."""
    before = await _locked(conn, key_id)
    status = before["status"]
    if status == "ACTIVE":
        raise _conflict(
            "ACTIVE_KEY", "The active key can't be retired; activate a replacement first."
        )
    if status in ("RETIRED", "COMPROMISED"):
        raise _conflict("INVALID_KEY_TRANSITION", f"The key is already {status}.")
    if status == "RETIRING":
        since = await (
            await conn.execute(
                "SELECT coalesce(max(occurred_at), %s) + %s <= now() AS ok "
                "FROM central_iam.key_rotation_events "
                "WHERE signing_key_id = %s AND event_type = 'RETIRING'",
                (before["updated_at"], RETIRING_OVERLAP, key_id),
            )
        ).fetchone()
        if not (since and since["ok"]):
            raise _conflict(
                "KEY_STILL_IN_OVERLAP",
                "Keep a retiring key published for at least 24 hours, so tokens it signed "
                "can still be verified (ADR-024).",
            )
    after = await _set(conn, key_id, "RETIRED", stamp="retired_at")
    await _event(conn, key_id, "RETIRED", actor, {"reason": reason})
    return before, after


async def compromise(
    conn: Connection, key_id: UUID, actor: UUID, reason: str, *, revoke_all_sessions: bool
) -> tuple[Row, Row, RevocationCounts]:
    """Any open state -> COMPROMISED: untrusted and out of JWKS at once (ADR-024).

    With ``revoke_all_sessions``, every SSO session in every tenant is revoked in
    this transaction (incident runbook), switching tenant context per tenant.
    """
    before = await _locked(conn, key_id)
    if before["status"] in ("RETIRED", "COMPROMISED"):
        raise _conflict("INVALID_KEY_TRANSITION", f"The key is already {before['status']}.")
    after = await _set(conn, key_id, "COMPROMISED", stamp="compromised_at")
    await _event(
        conn,
        key_id,
        "COMPROMISED",
        actor,
        {"reason": reason, "revoke_sessions": revoke_all_sessions},
    )
    total = RevocationCounts()
    if revoke_all_sessions:
        tenants = await (
            await conn.execute(
                "SELECT id FROM central_iam.tenants WHERE status <> 'RETIRED' ORDER BY id"
            )
        ).fetchall()
        for tenant in tenants:
            await conn.execute(
                "SELECT central_iam.set_request_context(%s, %s)", (tenant["id"], actor)
            )
            counts = await revoke_sessions(
                conn, tenant_id=tenant["id"], reason="signing_key_compromised"
            )
            total = RevocationCounts(
                total.sso_sessions + counts.sso_sessions,
                total.refresh_token_families + counts.refresh_token_families,
                total.refresh_tokens + counts.refresh_tokens,
                total.logout_notifications + counts.logout_notifications,
            )
        await conn.execute("SELECT central_iam.set_request_context(NULL, %s)", (actor,))
    return before, after, total
