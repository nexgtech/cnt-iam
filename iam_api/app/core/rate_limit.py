"""Redis fixed-window rate limiting (ADR-040).

One atomic ``INCR`` + ``EXPIRE`` per key and window. Keys carry a SHA-256 of the
subject (IP or client ID), never the raw value.
"""

import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import RedisError

WINDOW_SECONDS = 60
_KEY_PREFIX = "ciam:rl:"
_INCR_WITH_EXPIRY = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return n
"""


class RateLimiterUnavailableError(Exception):
    """Redis could not count the request."""


@dataclass(frozen=True, slots=True)
class Decision:
    """Whether the request is within its limit, and when the window resets."""

    allowed: bool
    retry_after: int


class RateLimiter:
    """Counts requests per (group, subject) in one-minute windows."""

    def __init__(self, client: Redis, *, clock: Callable[[], float] = time.time) -> None:
        self._client = client
        self._clock = clock

    async def hit(self, group: str, subject: str, limit: int) -> Decision:
        """Count one request for ``subject`` in ``group``.

        Raises:
            RateLimiterUnavailableError: Redis failed; the caller applies ADR-040's policy.
        """
        now = int(self._clock())
        window = now // WINDOW_SECONDS
        digest = hashlib.sha256(subject.encode()).hexdigest()[:32]
        key = f"{_KEY_PREFIX}{group}:{digest}:{window}"
        try:
            count: Any = await self._client.eval(_INCR_WITH_EXPIRY, 1, key, WINDOW_SECONDS + 5)
        except (RedisError, OSError) as exc:
            raise RateLimiterUnavailableError(type(exc).__name__) from None
        retry_after = WINDOW_SECONDS - (now % WINDOW_SECONDS)
        return Decision(allowed=int(count) <= limit, retry_after=max(1, retry_after))
