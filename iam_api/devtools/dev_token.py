"""Local-only development signer for admin access tokens (Sprint 1, option A).

Real tokens come from the token service with Vault signing (Sprint 3). Until
then this tool lets developers call the admin API locally:

    keygen   create an RSA-3072 key, keep the private key in .dev-keys/ (git-ignored)
             and register the *public* key in central_iam.signing_keys with
             key_reference 'dev-local:<kid>'
    mint     sign a short-lived RS256 at+jwt admin token with that key

The application never loads the private key; it validates these tokens exactly
like production tokens. Keys marked 'dev-local:' are trusted only when
ENVIRONMENT=local, and this tool refuses to run anywhere else.

Usage (see scripts/dev_token.sh, which sets the environment from ../.env):
    scripts/dev_token.sh keygen [--rotate]
    scripts/dev_token.sh mint --sub <principal-uuid> [--scope ...] [--auth-age 0] [--acr mfa]
"""

import argparse
import os
import secrets
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import psycopg
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from psycopg.types.json import Jsonb

from app.core.config import ConfigurationError, get_settings
from app.security.assurance import AssuranceLevel
from app.security.keys import DEV_KEY_REFERENCE_PREFIX
from app.security.tokens import MAX_LIFETIME_SECONDS

DEFAULT_KEYS_DIR = Path(__file__).resolve().parents[1] / ".dev-keys"
DEFAULT_SCOPE = "admin.read admin.write audit.read"


class DevTokenError(RuntimeError):
    """A user-facing error from the dev signer."""


@dataclass(frozen=True)
class DevKey:
    kid: str
    private_key: RSAPrivateKey


def _public_jwk(private_key: RSAPrivateKey, kid: str) -> dict[str, Any]:
    jwk: dict[str, Any] = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    jwk.update({"kid": kid, "alg": "RS256", "use": "sig"})
    return jwk


def _active_key(conn: psycopg.Connection[Any]) -> tuple[str, str] | None:
    row = conn.execute(
        "SELECT kid, key_reference FROM central_iam.signing_keys WHERE status = 'ACTIVE'"
    ).fetchone()
    return None if row is None else (str(row[0]), str(row[1]))


def keygen(conn: psycopg.Connection[Any], keys_dir: Path, *, rotate: bool = False) -> str:
    """Create and register a dev signing key, or return the current one.

    Raises:
        DevTokenError: If a non-dev key is ACTIVE (never overwrite real keys).
    """
    with conn.transaction():
        conn.execute("SELECT central_iam.set_request_context(NULL, NULL)")
        active = _active_key(conn)
        if active is not None:
            kid, reference = active
            if not reference.startswith(DEV_KEY_REFERENCE_PREFIX):
                raise DevTokenError(
                    f"a non-dev signing key ({kid}) is ACTIVE; refusing to touch it"
                )
            if not rotate and (keys_dir / f"{kid}.pem").exists():
                return kid
            conn.execute(
                "UPDATE central_iam.signing_keys SET status = 'RETIRED', retired_at = now() "
                "WHERE kid = %s",
                (kid,),
            )

        kid = f"dev-local-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(4)}"
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        keys_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = keys_dir / f"{kid}.pem"
        pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem)

        now = datetime.now(UTC)
        # Backdated publication satisfies the 24 h publish-before-sign rule for a local key.
        conn.execute(
            "INSERT INTO central_iam.signing_keys "
            "(kid, key_reference, public_jwk, status, published_at, activated_at) "
            "VALUES (%s, %s, %s, 'ACTIVE', %s, %s)",
            (
                kid,
                f"{DEV_KEY_REFERENCE_PREFIX}{kid}",
                Jsonb(_public_jwk(private_key, kid)),
                now - timedelta(hours=25),
                now,
            ),
        )
    return kid


def load_active_dev_key(conn: psycopg.Connection[Any], keys_dir: Path) -> DevKey:
    """Load the private key matching the ACTIVE dev signing key.

    Raises:
        DevTokenError: If there is no ACTIVE dev key or its private key file is missing.
    """
    with conn.transaction():
        conn.execute("SELECT central_iam.set_request_context(NULL, NULL)")
        active = _active_key(conn)
    if active is None or not active[1].startswith(DEV_KEY_REFERENCE_PREFIX):
        raise DevTokenError("no ACTIVE dev signing key; run: scripts/dev_token.sh keygen")
    path = keys_dir / f"{active[0]}.pem"
    if not path.exists():
        raise DevTokenError(
            f"private key {path} missing; run: scripts/dev_token.sh keygen --rotate"
        )
    private_key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(private_key, RSAPrivateKey):
        raise DevTokenError(f"{path} is not an RSA private key")
    return DevKey(kid=active[0], private_key=private_key)


def platform_tenant_id(conn: psycopg.Connection[Any]) -> uuid.UUID:
    """Look up the platform tenant created by the bootstrap job."""
    with conn.transaction():
        conn.execute("SELECT central_iam.set_request_context(NULL, NULL)")
        row = conn.execute(
            "SELECT tenant_id FROM central_iam.resolve_tenant_by_key('platform')"
        ).fetchone()
    if row is None:
        raise DevTokenError("platform tenant not found; run the bootstrap job first")
    return uuid.UUID(str(row[0]))


def open_session(
    conn: psycopg.Connection[Any],
    *,
    tenant_id: uuid.UUID,
    principal_id: uuid.UUID,
    assurance: AssuranceLevel = AssuranceLevel.MFA,
    auth_age_seconds: int = 0,
    hours: int = 8,
) -> str:
    """Open a real SSO session for the principal (ADR-016); return its ``sid``.

    The admin API requires the token's ``sid`` to name an ACTIVE session, so dev
    tokens behave like console tokens: revoking the session ends access.
    """
    sid = secrets.token_urlsafe(32)
    with conn.transaction():
        conn.execute("SELECT central_iam.set_request_context(%s, %s)", (tenant_id, principal_id))
        row = conn.execute(
            "SELECT m.id AS membership_id, "
            "(SELECT id FROM central_iam.identity_providers "
            "  WHERE tenant_id = m.tenant_id AND status = 'ACTIVE' LIMIT 1) AS idp_id "
            "FROM central_iam.tenant_memberships m "
            "WHERE m.tenant_id = %s AND m.principal_id = %s AND m.status = 'ACTIVE'",
            (tenant_id, principal_id),
        ).fetchone()
        if row is None or row[1] is None:
            raise DevTokenError(
                "the principal needs an ACTIVE membership and the tenant an ACTIVE "
                "identity provider"
            )
        conn.execute(
            "INSERT INTO central_iam.sso_sessions (tenant_id, principal_id, membership_id, "
            "identity_provider_id, sid, cookie_digest, authenticated_at, auth_time, "
            "auth_time_source, assurance_level, acr, idle_expires_at, absolute_expires_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, now(), now() - make_interval(secs => %s), "
            "'UPSTREAM_CLAIM', %s, %s, now() + make_interval(hours => %s), "
            "now() + make_interval(hours => %s))",
            (
                tenant_id,
                principal_id,
                row[0],
                row[1],
                sid,
                secrets.token_bytes(32),  # no browser holds this session's cookie
                auth_age_seconds,
                assurance.name,
                assurance.acr,
                hours,
                hours,
            ),
        )
    return sid


def mint(
    key: DevKey,
    *,
    issuer: str,
    audience: str,
    subject: uuid.UUID,
    tenant_id: uuid.UUID,
    scope: str = DEFAULT_SCOPE,
    assurance: AssuranceLevel = AssuranceLevel.MFA,
    auth_age_seconds: int = 0,
    lifetime_seconds: int = 300,
    client_id: str = "dev-admin-console",
    sid: str | None = None,
    now: int | None = None,
) -> str:
    """Sign an RS256 ``at+jwt`` access token with the dev key."""
    if not 0 < lifetime_seconds <= MAX_LIFETIME_SECONDS:
        raise DevTokenError(f"lifetime must be 1..{MAX_LIFETIME_SECONDS} seconds")
    issued = int(time.time()) if now is None else now
    claims = {
        "iss": issuer,
        "sub": str(subject),
        "aud": audience,
        "client_id": client_id,
        "tenant_id": str(tenant_id),
        "scope": scope,
        "iat": issued,
        "exp": issued + lifetime_seconds,
        "jti": str(uuid.uuid4()),
        "auth_time": issued - auth_age_seconds,
        "acr": assurance.acr,
        "sid": sid or f"dev-{secrets.token_urlsafe(16)}",
    }
    return jwt.encode(
        claims, key.private_key, algorithm="RS256", headers={"kid": key.kid, "typ": "at+jwt"}
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(prog="dev_token", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("keygen", help="create/register the local dev signing key")
    gen.add_argument(
        "--rotate", action="store_true", help="retire the current dev key and make a new one"
    )
    mint_cmd = sub.add_parser("mint", help="print a signed admin access token")
    mint_cmd.add_argument("--sub", required=True, type=uuid.UUID, help="principal UUID")
    mint_cmd.add_argument("--tenant", type=uuid.UUID, help="tenant UUID (default: platform tenant)")
    mint_cmd.add_argument("--scope", default=DEFAULT_SCOPE)
    mint_cmd.add_argument(
        "--acr", default="mfa", choices=[level.name.lower() for level in AssuranceLevel]
    )
    mint_cmd.add_argument("--auth-age", type=int, default=0, help="seconds since authentication")
    mint_cmd.add_argument("--lifetime", type=int, default=300)
    args = parser.parse_args(argv)

    try:
        settings = get_settings()
    except ConfigurationError as exc:
        print(f"dev_token: {exc}", file=sys.stderr)
        return 2
    if not settings.is_local:
        print("dev_token: refusing to run unless ENVIRONMENT=local", file=sys.stderr)
        return 2

    try:
        with psycopg.connect(settings.postgres_conninfo(), autocommit=True) as conn:
            if args.command == "keygen":
                kid = keygen(conn, DEFAULT_KEYS_DIR, rotate=args.rotate)
                print(f"dev signing key ACTIVE: {kid}", file=sys.stderr)
                return 0
            key = load_active_dev_key(conn, DEFAULT_KEYS_DIR)
            tenant = args.tenant or platform_tenant_id(conn)
            assurance = AssuranceLevel[args.acr.upper()]
            sid = open_session(
                conn,
                tenant_id=tenant,
                principal_id=args.sub,
                assurance=assurance,
                auth_age_seconds=args.auth_age,
            )
        token = mint(
            key,
            issuer=settings.iam_issuer,
            audience=settings.admin_api_audience,
            subject=args.sub,
            tenant_id=tenant,
            scope=args.scope,
            assurance=assurance,
            auth_age_seconds=args.auth_age,
            lifetime_seconds=args.lifetime,
            sid=sid,
        )
    except (DevTokenError, psycopg.Error) as exc:
        print(f"dev_token: {exc}", file=sys.stderr)
        return 1
    print(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
