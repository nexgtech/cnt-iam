"""Rate limiter and middleware failure policy (ADR-040)."""

from typing import Any

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError
from starlette.types import Message, Receive, Scope, Send

from app.core.rate_limit import Decision, RateLimiter, RateLimiterUnavailableError
from app.middleware.rate_limit import RateLimitMiddleware, RateLimits

LIMITS = RateLimits(authorize_per_ip=5, authorize_per_client=5, callback_per_ip=5, admin_per_ip=5)


class _DownRedis:
    async def eval(self, *_: Any) -> Any:
        raise RedisConnectionError("down")


class _CountingRedis:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []

    async def eval(self, *args: Any) -> Any:
        self.calls.append(args)
        return len(self.calls)


class _DownLimiter:
    async def hit(self, *_: Any) -> Decision:
        raise RateLimiterUnavailableError("ConnectionError")


async def test_limiter_counts_in_one_minute_windows() -> None:
    redis = _CountingRedis()
    limiter = RateLimiter(redis, clock=lambda: 1_800_000_015.0)  # type: ignore[arg-type]
    first = await limiter.hit("g", "1.2.3.4", 2)
    second = await limiter.hit("g", "1.2.3.4", 2)
    third = await limiter.hit("g", "1.2.3.4", 2)
    assert (first.allowed, second.allowed, third.allowed) == (True, True, False)
    assert third.retry_after == 45
    key = redis.calls[0][2]
    assert key.startswith("ciam:rl:g:") and "1.2.3.4" not in key
    assert key.endswith(f":{1_800_000_015 // 60}")


async def test_limiter_reports_redis_failure() -> None:
    limiter = RateLimiter(_DownRedis())  # type: ignore[arg-type]
    with pytest.raises(RateLimiterUnavailableError):
        await limiter.hit("g", "x", 1)


async def _call(path: str) -> tuple[int, bool]:
    reached = False

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        nonlocal reached
        reached = True
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    middleware = RateLimitMiddleware(app, limiter=_DownLimiter(), limits=LIMITS)  # type: ignore[arg-type]
    sent: list[Message] = []

    async def receive() -> Message:
        return {"type": "http.request", "body": b""}

    async def send(message: Message) -> None:
        sent.append(message)

    scope: Scope = {
        "type": "http",
        "method": "GET",
        "path": path,
        "query_string": b"client_id=a",
        "headers": [],
        "client": ("10.0.0.1", 1),
    }
    await middleware(scope, receive, send)
    return int(sent[0]["status"]), reached


@pytest.mark.parametrize("path", ["/iam/authorize", "/iam/callback/entra"])
async def test_protocol_paths_fail_closed_without_redis(path: str) -> None:
    assert await _call(path) == (503, False)


async def test_admin_fails_open_without_redis() -> None:
    assert await _call("/iam/api/v1/admin/me") == (204, True)


async def test_other_paths_are_never_counted() -> None:
    assert await _call("/iam/jwks") == (204, True)
    assert await _call("/iam/api/v1/administrators") == (204, True)  # prefix match is exact
