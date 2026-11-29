"""Resolve secret references to values, with a short cache (ADR-036, ADR-039).

* ``akv:<vault>/<secret>``: Azure Key Vault (vault must be in KEY_VAULT_NAMES).
* ``env:<VAR>``: an environment variable, local development only.

Values are cached for at most ``SECRET_CACHE_SECONDS`` (5 minutes). After Entra
rejects a client secret (``invalid_client``), callers ``invalidate`` the
reference and resolve once more, so an in-place rotation is picked up at once.
Values are ``SecretStr`` and are never logged.
"""

import asyncio
import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime

from pydantic import SecretStr

from app.core.key_vault import (
    SecretNotFoundError,
    SecretStore,
    SecretStoreUnavailableError,
)
from app.core.secrets import SecretReference


@dataclass(frozen=True, slots=True)
class ResolvedSecret:
    """A secret value and what is known about its expiry."""

    value: SecretStr
    expires_at: datetime | None
    version: str | None


class SecretResolver:
    """Resolves references, caching each for a bounded time."""

    def __init__(
        self,
        store: SecretStore | None,
        *,
        allow_env: bool,
        cache_seconds: int,
        environ: Mapping[str, str] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._store = store
        self._allow_env = allow_env
        self._cache_seconds = cache_seconds
        self._environ = environ if environ is not None else os.environ
        self._clock = clock
        self._cache: dict[str, tuple[ResolvedSecret, float]] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def resolve(self, reference: str) -> ResolvedSecret:
        """The value for ``reference``, from cache if fresh.

        Raises:
            SecretReferenceError: Malformed, or ``env:`` outside local.
            SecretStoreError: Not found, access denied, or Key Vault unavailable.
        """
        ref = SecretReference.parse(reference, allow_env=self._allow_env)
        key = str(ref)
        cached = self._fresh(key)
        if cached is not None:
            return cached
        # One fetch per reference at a time: concurrent requests share it.
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            cached = self._fresh(key)
            if cached is not None:
                return cached
            resolved = await self._fetch(ref)
            self._cache[key] = (resolved, self._clock())
            return resolved

    def invalidate(self, reference: str) -> None:
        """Forget a cached value (after Entra rejected it), so the next resolve re-reads."""
        self._cache.pop(reference, None)

    def _fresh(self, key: str) -> ResolvedSecret | None:
        entry = self._cache.get(key)
        if entry is None:
            return None
        resolved, loaded_at = entry
        if self._clock() - loaded_at >= self._cache_seconds:
            del self._cache[key]
            return None
        return resolved

    async def _fetch(self, ref: SecretReference) -> ResolvedSecret:
        if ref.scheme == "env":
            value = self._environ.get(ref.location)
            if not value:
                raise SecretNotFoundError("the environment variable is not set")
            return ResolvedSecret(value=SecretStr(value), expires_at=None, version=None)
        if self._store is None:
            raise SecretStoreUnavailableError("Key Vault is not configured (KEY_VAULT_NAMES)")
        assert ref.vault_name is not None and ref.secret_name is not None  # noqa: S101 - akv:
        stored = await self._store.get_secret(ref.vault_name, ref.secret_name)
        return ResolvedSecret(
            value=stored.value, expires_at=stored.expires_at, version=stored.version
        )
