"""Redis client for non-authoritative, ephemeral state (ADR-009)."""

import logging
from typing import Self

from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.config import Settings

logger = logging.getLogger(__name__)


class Cache:
    """Thin wrapper so the rest of the app never depends on client construction."""

    def __init__(self, client: Redis) -> None:
        self._client = client

    @classmethod
    def from_settings(cls, settings: Settings) -> Self:
        """Build a client from settings (connects lazily)."""
        client = Redis.from_url(
            settings.redis_url.get_secret_value(),
            socket_connect_timeout=settings.redis_timeout_seconds,
            socket_timeout=settings.redis_timeout_seconds,
            decode_responses=False,
        )
        return cls(client)

    @property
    def client(self) -> Redis:
        """Underlying async client."""
        return self._client

    async def is_ready(self) -> bool:
        """Readiness: Redis answers PING."""
        try:
            return bool(await self._client.ping())
        except (RedisError, OSError):
            logger.warning("redis readiness check failed", exc_info=True)
            return False

    async def close(self) -> None:
        """Close the connection pool."""
        await self._client.aclose()
