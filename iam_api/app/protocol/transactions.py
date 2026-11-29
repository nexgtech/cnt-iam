"""Authorization transactions in Redis (SDD §4.1).

* At most 10 minutes, single use, bound to the browser by a ``__Host-`` cookie
  holding 256 random bits.
* Redis is keyed by the cookie's SHA-256 digest, never the cookie itself.
* The upstream PKCE verifier is **derived** from the cookie value (HMAC), never
  stored, so whoever can read Redis can't redeem the Entra code.
Redis holds only this short-lived state; it is never the durable session store.
"""

import base64
import hashlib
import hmac
import json
import secrets
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import RedisError

TRANSACTION_COOKIE = "__Host-ciam_txn"
TRANSACTION_TTL_SECONDS = 600
_KEY_PREFIX = "ciam:authz-txn:"


class TransactionUnavailableError(Exception):
    """Redis could not store or read the transaction."""


def _key(cookie_value: str) -> str:
    return _KEY_PREFIX + hashlib.sha256(cookie_value.encode()).hexdigest()


def b64url(raw: bytes) -> str:
    """Unpadded base64url."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def upstream_pkce(cookie_value: str) -> tuple[str, str]:
    """(verifier, S256 challenge) for the Entra request, derived from the cookie."""
    verifier = b64url(
        hmac.new(cookie_value.encode(), b"entra-pkce-verifier", hashlib.sha256).digest()
    )
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge


class TransactionStore:
    """Create, read and consume authorization transactions."""

    def __init__(self, client: Redis) -> None:
        self._client = client

    async def create(self, record: dict[str, Any]) -> str:
        """Store ``record``; return the cookie value (256 random bits)."""
        cookie_value = secrets.token_urlsafe(32)
        await self._write(cookie_value, record)
        return cookie_value

    async def update(self, cookie_value: str, record: dict[str, Any]) -> None:
        """Replace the record, keeping the remaining lifetime."""
        try:
            await self._client.set(_key(cookie_value), json.dumps(record), keepttl=True, xx=True)
        except RedisError as exc:
            raise TransactionUnavailableError(type(exc).__name__) from None

    async def _write(self, cookie_value: str, record: dict[str, Any]) -> None:
        try:
            await self._client.set(
                _key(cookie_value), json.dumps(record), ex=TRANSACTION_TTL_SECONDS
            )
        except RedisError as exc:
            raise TransactionUnavailableError(type(exc).__name__) from None

    async def get(self, cookie_value: str | None) -> dict[str, Any] | None:
        """The transaction, or None if absent or expired."""
        if not cookie_value:
            return None
        try:
            raw = await self._client.get(_key(cookie_value))
        except RedisError as exc:
            raise TransactionUnavailableError(type(exc).__name__) from None
        return None if raw is None else dict(json.loads(raw))

    async def consume(self, cookie_value: str | None) -> dict[str, Any] | None:
        """Read and delete in one step (single use)."""
        if not cookie_value:
            return None
        try:
            raw = await self._client.getdel(_key(cookie_value))
        except RedisError as exc:
            raise TransactionUnavailableError(type(exc).__name__) from None
        return None if raw is None else dict(json.loads(raw))
