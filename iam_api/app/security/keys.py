"""Public signing-key resolution from ``central_iam.signing_keys`` (ADR-011, ADR-024).

Central IAM validates its own tokens against the public JWKs in its signing-key
metadata: keys that are PUBLISHED, ACTIVE or RETIRING are trusted for
verification. Private keys never reach this process.

Keys whose ``key_reference`` starts with ``dev-local:`` are registered by the
local development signer (``iam_api/devtools``). They are trusted only when the
resolver is built with ``trust_dev_keys=True``, which settings allow only for
``ENVIRONMENT=local``; anywhere else such a row is ignored.
"""

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Any, Protocol

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from app.core.database import Database

logger = logging.getLogger(__name__)

DEV_KEY_REFERENCE_PREFIX = "dev-local:"
MIN_RSA_KEY_BITS = 3072

_TRUSTED_KEYS_SQL = """
SELECT kid, public_jwk, key_reference
  FROM central_iam.signing_keys
 WHERE status IN ('PUBLISHED', 'ACTIVE', 'RETIRING')
   AND algorithm = 'RS256'
"""


class KeyResolver(Protocol):
    """Looks up verification keys by ``kid``."""

    async def get(self, kid: str) -> RSAPublicKey | None:
        """Return the trusted key for ``kid`` from the cache, or ``None``."""
        ...

    async def refresh(self) -> None:
        """Reload trusted keys (rate-limited by implementations)."""
        ...


def load_public_jwk(jwk: dict[str, Any]) -> RSAPublicKey:
    """Parse and check a public RS256 JWK.

    Raises:
        ValueError: If the JWK is not an RSA public key of at least 3072 bits.
    """
    if jwk.get("kty") != "RSA" or any(member in jwk for member in ("d", "p", "q")):
        raise ValueError("signing key must be an RSA public JWK")
    key = jwt.PyJWK(jwk, algorithm="RS256").key
    if not isinstance(key, RSAPublicKey) or key.key_size < MIN_RSA_KEY_BITS:
        raise ValueError(f"signing key must be RSA >= {MIN_RSA_KEY_BITS} bits")
    return key


class DatabaseKeyResolver:
    """Caches trusted public keys; refreshes on TTL expiry or an unknown ``kid``.

    Refreshes are rate-limited so a stream of tokens with random ``kid`` values
    cannot turn into a database query per request.
    """

    def __init__(
        self,
        database: Database,
        *,
        trust_dev_keys: bool,
        ttl_seconds: float = 300.0,
        min_refresh_interval_seconds: float = 10.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._database = database
        self._trust_dev_keys = trust_dev_keys
        self._ttl = ttl_seconds
        self._min_interval = min_refresh_interval_seconds
        self._clock = clock
        self._keys: dict[str, RSAPublicKey] = {}
        self._loaded_at: float | None = None
        self._lock = asyncio.Lock()

    async def get(self, kid: str) -> RSAPublicKey | None:
        """Return the trusted key for ``kid``, loading the cache if stale."""
        if self._loaded_at is None or self._clock() - self._loaded_at >= self._ttl:
            await self.refresh()
        return self._keys.get(kid)

    def invalidate(self) -> None:
        """Drop the cache so the next lookup reloads (after a key compromise).

        Other processes pick the change up within their TTL (ADR-024: the residual
        exposure is the cache age plus the access-token lifetime).
        """
        self._keys = {}
        self._loaded_at = None

    async def refresh(self) -> None:
        """Reload keys unless a reload happened within the minimum interval."""
        async with self._lock:
            now = self._clock()
            if self._loaded_at is not None and now - self._loaded_at < self._min_interval:
                return
            async with self._database.platform_transaction() as conn:
                rows = await (await conn.execute(_TRUSTED_KEYS_SQL)).fetchall()
            keys: dict[str, RSAPublicKey] = {}
            for row in rows:
                if (
                    str(row["key_reference"]).startswith(DEV_KEY_REFERENCE_PREFIX)
                    and not self._trust_dev_keys
                ):
                    logger.warning(
                        "ignoring dev-signer key outside local", extra={"kid": row["kid"]}
                    )
                    continue
                try:
                    keys[row["kid"]] = load_public_jwk(row["public_jwk"])
                except (ValueError, jwt.PyJWTError):
                    logger.exception("ignoring invalid signing key", extra={"kid": row["kid"]})
            self._keys = keys
            self._loaded_at = now
