"""Central IAM access-token validation (RFC 9068 profile, ADR-024, SDD §7.4)."""

import base64
import binascii
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import jwt

from app.security.assurance import AssuranceLevel
from app.security.keys import KeyResolver

ALGORITHM = "RS256"
ACCEPTED_TYP = frozenset({"at+jwt", "application/at+jwt"})
CLOCK_SKEW_SECONDS = 60
MAX_LIFETIME_SECONDS = 900  # platform maximum for access tokens (ADR-024)
REQUIRED_CLAIMS = ("iss", "sub", "aud", "exp", "iat", "jti", "client_id", "tenant_id", "scope")


def _reject_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    names = [name for name, _ in pairs]
    if len(names) != len(set(names)):
        raise ValueError("duplicate member name")
    return dict(pairs)


def _has_duplicate_members(token: str) -> bool:
    """Whether the header or payload JSON repeats a member name.

    JSON parsers disagree on duplicates (first vs last wins); RFC 7515 §4 allows
    rejecting them, and we do, so no two parsers can read one token differently.
    """
    try:
        for segment in token.split(".")[:2]:
            raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
            json.loads(raw, object_pairs_hook=_reject_duplicate_members)
    except ValueError:
        return True
    except (binascii.Error, TypeError):
        return False  # not decodable: PyJWT reports it as malformed
    return False


class InvalidTokenError(Exception):
    """The token is not a valid Central IAM access token for this audience.

    The message is for logs only; clients receive a generic ``invalid_token``.
    """


@dataclass(frozen=True, slots=True)
class AccessTokenClaims:
    """Validated claims of a Central IAM access token."""

    subject: UUID
    tenant_id: UUID
    client_id: str
    scopes: frozenset[str]
    token_id: str
    issued_at: int
    expires_at: int
    auth_time: int | None
    assurance: AssuranceLevel
    session_id: str | None


class AccessTokenValidator:
    """Validates tokens for one audience. Never trusts token-supplied key URLs."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        keys: KeyResolver,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._issuer = issuer
        self._audience = audience
        self._keys = keys
        self._clock = clock

    async def validate(self, token: str) -> AccessTokenClaims:
        """Validate signature, header, issuer, audience, time and required claims.

        Raises:
            InvalidTokenError: On any failure.
        """
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise InvalidTokenError("malformed token") from exc
        if _has_duplicate_members(token):
            raise InvalidTokenError("duplicate JSON member names in header or payload")
        if header.get("alg") != ALGORITHM:
            raise InvalidTokenError(f"algorithm {header.get('alg')!r} not allowed")
        if str(header.get("typ", "")).lower() not in ACCEPTED_TYP:
            raise InvalidTokenError("not an access token (typ must be at+jwt)")
        if any(name in header for name in ("jku", "x5u", "jwk", "x5c")):
            raise InvalidTokenError("token-supplied key material is never trusted")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise InvalidTokenError("missing kid")

        key = await self._keys.get(kid)
        if key is None:
            await self._keys.refresh()  # unknown kid: refresh once, then reject
            key = await self._keys.get(kid)
        if key is None:
            raise InvalidTokenError("unknown signing key")

        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=[ALGORITHM],
                audience=self._audience,
                issuer=self._issuer,
                leeway=CLOCK_SKEW_SECONDS,
                options={"require": list(REQUIRED_CLAIMS), "strict_aud": True},
            )
        except jwt.PyJWTError as exc:
            raise InvalidTokenError(f"token rejected: {type(exc).__name__}") from exc
        return self._parse(claims)

    def _parse(self, claims: dict[str, Any]) -> AccessTokenClaims:
        now = self._clock()
        issued_at, expires_at = claims["iat"], claims["exp"]
        if not isinstance(issued_at, int) or not isinstance(expires_at, int):
            raise InvalidTokenError("iat/exp must be integers")
        if issued_at > now + CLOCK_SKEW_SECONDS:
            raise InvalidTokenError("token issued in the future")
        if expires_at - issued_at > MAX_LIFETIME_SECONDS:
            raise InvalidTokenError("token lifetime exceeds platform maximum")
        scope = claims["scope"]
        if not isinstance(scope, str):
            raise InvalidTokenError("scope must be a space-delimited string")
        auth_time = claims.get("auth_time")
        if auth_time is not None and not isinstance(auth_time, int):
            raise InvalidTokenError("auth_time must be an integer")
        try:
            subject = UUID(str(claims["sub"]))
            tenant_id = UUID(str(claims["tenant_id"]))
        except ValueError as exc:
            raise InvalidTokenError("sub and tenant_id must be UUIDs") from exc
        session_id = claims.get("sid")
        return AccessTokenClaims(
            subject=subject,
            tenant_id=tenant_id,
            client_id=str(claims["client_id"]),
            scopes=frozenset(scope.split()),
            token_id=str(claims["jti"]),
            issued_at=issued_at,
            expires_at=expires_at,
            auth_time=auth_time,
            assurance=AssuranceLevel.from_acr(claims.get("acr")),
            session_id=str(session_id) if session_id is not None else None,
        )
