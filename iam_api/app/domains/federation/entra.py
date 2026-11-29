"""Microsoft Entra ID as the upstream identity provider (ADR-018, ADR-019, ADR-020; SDD §4.3).

* Metadata and signing keys are fetched only from the identity provider's exact,
  tenant-specific issuer (``https://login.microsoftonline.com/{tid}/v2.0``), and
  every endpoint they name must stay on the Entra authority host (egress
  allowlist). ``common``/``organizations`` are never used.
* ID tokens are validated strictly; the identity key is (issuer, ``oid``). ``sub``,
  email, UPN and name are never used to find anyone.
* Nothing here logs or returns token contents beyond the validated claims.
"""

import asyncio
import hmac
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from app.domains.federation.models import ENTRA_CONSUMERS_TENANT_ID, entra_issuer
from app.security.jose import TOKEN_SUPPLIED_KEY_HEADERS, has_duplicate_members

logger = logging.getLogger(__name__)

ENTRA_AUTHORITY_HOST = "login.microsoftonline.com"  # egress allowlist (SDD §4.3)
ALGORITHM = "RS256"
CLOCK_SKEW_SECONDS = 60
METADATA_TTL_SECONDS = 24 * 3600
JWKS_TTL_SECONDS = 24 * 3600
MIN_REFRESH_INTERVAL_SECONDS = 60.0  # an unknown kid can't force more than this
MAX_DOCUMENT_BYTES = 256 * 1024
MIN_ENTRA_KEY_BITS = 2048
GUEST_ACCT = 1
REQUIRED_ID_TOKEN_CLAIMS = ("iss", "aud", "exp", "iat", "nbf", "tid", "oid", "sub", "nonce", "ver")


class EntraError(Exception):
    """Entra could not be used safely. Messages are for logs; users see a generic error."""


class EntraUnavailableError(EntraError):
    """Metadata or keys could not be fetched (or failed validation)."""


class EntraTokenError(EntraError):
    """The ID token is not acceptable."""


@dataclass(frozen=True, slots=True)
class EntraMetadata:
    """The parts of the tenant's OpenID configuration Central IAM uses."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    end_session_endpoint: str | None


@dataclass(frozen=True, slots=True)
class EntraIdentity:
    """Validated upstream identity. The key is (``issuer``, ``oid``) only (ADR-019)."""

    issuer: str
    tid: UUID
    oid: UUID
    sub: str  # diagnostics only; pairwise per Entra app, never a lookup key
    is_guest: bool  # ``acct`` = 1, or absent (fail closed, ADR-019)
    name: str | None  # display only
    preferred_username: str | None  # display only
    email: str | None  # display only; never asserted as verified
    roles: tuple[str, ...]
    acrs: tuple[str, ...]  # Conditional Access authentication contexts (ADR-022)
    amr: tuple[str, ...]
    auth_time: int | None
    issued_at: int


def _on_authority_host(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.hostname == ENTRA_AUTHORITY_HOST and not parts.username


def _string_list(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise EntraTokenError("list claim has the wrong shape")
    return tuple(value)


def _optional_str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


class EntraDirectory:
    """Metadata and signing keys per Entra directory, cached with bounded refresh."""

    def __init__(
        self, http: httpx.AsyncClient, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._http = http
        self._clock = clock
        self._metadata: dict[UUID, tuple[EntraMetadata, float]] = {}
        self._keys: dict[UUID, tuple[dict[str, RSAPublicKey], float]] = {}
        self._lock = asyncio.Lock()

    async def _get_json(self, url: str) -> dict[str, Any]:
        if not _on_authority_host(url):
            raise EntraUnavailableError("refusing a URL outside the Entra authority host")
        try:
            response = await self._http.get(url, follow_redirects=False)
        except httpx.HTTPError as exc:
            raise EntraUnavailableError(f"Entra request failed: {type(exc).__name__}") from None
        if response.status_code != httpx.codes.OK:
            raise EntraUnavailableError(f"Entra returned {response.status_code}")
        if len(response.content) > MAX_DOCUMENT_BYTES:
            raise EntraUnavailableError("Entra document too large")
        try:
            data = response.json()
        except ValueError:
            raise EntraUnavailableError("Entra returned invalid JSON") from None
        if not isinstance(data, dict):
            raise EntraUnavailableError("Entra returned an unexpected document")
        return data

    async def metadata(self, tid: UUID) -> EntraMetadata:
        """The directory's OpenID configuration, from the exact tenant-specific issuer.

        Raises:
            EntraUnavailableError: Unreachable, or the document fails validation.
        """
        cached = self._metadata.get(tid)
        if cached is not None and self._clock() - cached[1] < METADATA_TTL_SECONDS:
            return cached[0]
        issuer = entra_issuer(tid)
        data = await self._get_json(f"{issuer}/.well-known/openid-configuration")
        if data.get("issuer") != issuer:
            raise EntraUnavailableError("metadata issuer does not match the directory")
        endpoints = {
            name: data.get(name)
            for name in ("authorization_endpoint", "token_endpoint", "jwks_uri")
        }
        for name, url in endpoints.items():
            if not isinstance(url, str) or not _on_authority_host(url):
                raise EntraUnavailableError(f"metadata {name} is outside the Entra authority host")
        end_session = data.get("end_session_endpoint")
        metadata = EntraMetadata(
            issuer=issuer,
            authorization_endpoint=str(endpoints["authorization_endpoint"]),
            token_endpoint=str(endpoints["token_endpoint"]),
            jwks_uri=str(endpoints["jwks_uri"]),
            end_session_endpoint=end_session
            if isinstance(end_session, str) and _on_authority_host(end_session)
            else None,
        )
        self._metadata[tid] = (metadata, self._clock())
        return metadata

    async def signing_key(self, tid: UUID, kid: str) -> RSAPublicKey:
        """The directory's key for ``kid``; an unknown ``kid`` triggers one bounded refresh.

        Raises:
            EntraTokenError: The ``kid`` is not among the directory's keys.
            EntraUnavailableError: Keys could not be fetched.
        """
        cached = self._keys.get(tid)
        fresh = cached is not None and self._clock() - cached[1] < JWKS_TTL_SECONDS
        if cached is not None and fresh and kid in cached[0]:
            return cached[0][kid]
        async with self._lock:
            cached = self._keys.get(tid)
            recently = (
                cached is not None and self._clock() - cached[1] < MIN_REFRESH_INTERVAL_SECONDS
            )
            if cached is None or not recently:
                metadata = await self.metadata(tid)
                keys = self._parse_jwks(await self._get_json(metadata.jwks_uri))
                self._keys[tid] = (keys, self._clock())
                cached = self._keys[tid]
        if kid not in cached[0]:
            raise EntraTokenError("unknown signing key")
        return cached[0][kid]

    @staticmethod
    def _parse_jwks(data: dict[str, Any]) -> dict[str, RSAPublicKey]:
        keys: dict[str, RSAPublicKey] = {}
        entries = data.get("keys")
        if not isinstance(entries, list):
            raise EntraUnavailableError("JWKS has no keys")
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("kty") != "RSA":
                continue
            if entry.get("use", "sig") != "sig" or not isinstance(entry.get("kid"), str):
                continue
            try:
                key = jwt.PyJWK(
                    {k: v for k, v in entry.items() if k in ("kty", "n", "e", "kid")},
                    algorithm=ALGORITHM,
                ).key
            except jwt.PyJWTError:
                logger.warning(
                    "ignoring an unusable Entra signing key", extra={"kid": entry["kid"]}
                )
                continue
            if isinstance(key, RSAPublicKey) and key.key_size >= MIN_ENTRA_KEY_BITS:
                keys[entry["kid"]] = key
        if not keys:
            raise EntraUnavailableError("JWKS has no usable RSA signing keys")
        return keys


class EntraTokenValidator:
    """Validates Entra v2.0 ID tokens for one directory and client (SDD §4.3)."""

    def __init__(
        self, directory: EntraDirectory, *, clock: Callable[[], float] = time.time
    ) -> None:
        self._directory = directory
        self._clock = clock

    async def validate_id_token(
        self, token: str, *, tid: UUID, client_id: str, nonce: str
    ) -> EntraIdentity:
        """Validate an ID token from the directory ``tid`` for ``client_id``.

        Raises:
            EntraTokenError: Any check fails.
            EntraUnavailableError: Keys could not be fetched.
        """
        if tid == ENTRA_CONSUMERS_TENANT_ID:
            raise EntraTokenError("the consumer-accounts directory is never federated")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise EntraTokenError("malformed token") from None
        if has_duplicate_members(token):
            raise EntraTokenError("duplicate JSON member names")
        if header.get("alg") != ALGORITHM:
            raise EntraTokenError("algorithm not allowed")
        if any(name in header for name in TOKEN_SUPPLIED_KEY_HEADERS):
            raise EntraTokenError("token-supplied key material is never trusted")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise EntraTokenError("missing kid")
        key = await self._directory.signing_key(tid, kid)
        issuer = entra_issuer(tid)
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=[ALGORITHM],
                audience=client_id,
                issuer=issuer,
                leeway=CLOCK_SKEW_SECONDS,
                options={"require": list(REQUIRED_ID_TOKEN_CLAIMS), "strict_aud": True},
            )
        except jwt.PyJWTError as exc:
            raise EntraTokenError(f"token rejected: {type(exc).__name__}") from None
        return self._identity(claims, issuer=issuer, tid=tid, nonce=nonce)

    def _identity(
        self, claims: dict[str, Any], *, issuer: str, tid: UUID, nonce: str
    ) -> EntraIdentity:
        if claims["ver"] != "2.0":
            raise EntraTokenError("only v2.0 ID tokens are accepted")
        if str(claims["tid"]).lower() != str(tid):
            raise EntraTokenError("tid does not match the configured directory")
        token_nonce = claims["nonce"]
        if not isinstance(token_nonce, str) or not hmac.compare_digest(
            token_nonce.encode(), nonce.encode()
        ):
            raise EntraTokenError("nonce mismatch")
        issued_at = claims["iat"]
        if not isinstance(issued_at, int) or issued_at > self._clock() + CLOCK_SKEW_SECONDS:
            raise EntraTokenError("invalid iat")
        try:
            oid = UUID(str(claims["oid"]))
        except ValueError:
            raise EntraTokenError("oid is not a UUID") from None
        auth_time = claims.get("auth_time")
        if auth_time is not None and not isinstance(auth_time, int):
            raise EntraTokenError("auth_time must be an integer")
        acct = claims.get("acct")
        return EntraIdentity(
            issuer=issuer,
            tid=tid,
            oid=oid,
            sub=str(claims["sub"]),
            is_guest=acct != 0,  # 1 = guest; absent or anything else: guest (fail closed)
            name=_optional_str(claims.get("name")),
            preferred_username=_optional_str(claims.get("preferred_username")),
            email=_optional_str(claims.get("email")),
            roles=_string_list(claims.get("roles")),
            acrs=_string_list(claims.get("acrs")),
            amr=_string_list(claims.get("amr")),
            auth_time=auth_time,
            issued_at=issued_at,
        )
