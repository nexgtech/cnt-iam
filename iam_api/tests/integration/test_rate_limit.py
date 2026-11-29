"""Rate limits on protocol and admin paths, against real Redis (ADR-040)."""

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from redis import Redis

from app.main import create_app
from tests.integration.conftest import AdminFactory, PgInfo, Platform, integration_settings
from tests.integration.test_admin_auth import bearer

pytestmark = pytest.mark.integration

ME = "/iam/api/v1/admin/me"
AUTHORIZE = "/iam/authorize"
CALLBACK = "/iam/callback/entra"

Client = Callable[[str], httpx.AsyncClient]


@asynccontextmanager
async def limited(pg: PgInfo, redis_url: str, **limits: int) -> AsyncIterator[Client]:
    """The app with the given per-minute limits; ``client(ip)`` connects from ``ip``."""
    settings = integration_settings(
        pg, redis_url, **{f"rate_limit_{name}": value for name, value in limits.items()}
    )
    app: FastAPI = create_app(settings)
    clients: list[httpx.AsyncClient] = []

    def client(ip: str) -> httpx.AsyncClient:
        transport = httpx.ASGITransport(app=app, client=(ip, 40000))
        c = httpx.AsyncClient(transport=transport, base_url="http://test")
        clients.append(c)
        return c

    async with app.router.lifespan_context(app):
        try:
            yield client
        finally:
            for c in clients:
                await c.aclose()


def fresh_ip() -> str:
    """A unique TEST-NET-style address, so counters never collide across tests."""
    n = uuid4().int
    return f"10.{n % 250}.{(n >> 8) % 250}.{(n >> 16) % 250 + 1}"


async def test_authorize_is_limited_per_source_ip(pg: PgInfo, redis_url: str) -> None:
    async with limited(pg, redis_url, authorize_per_ip=3) as client:
        ip = fresh_ip()
        statuses = [
            (await client(ip).get(AUTHORIZE, params={"client_id": f"c{i}"})).status_code
            for i in range(4)
        ]
        assert statuses[:3] == [400, 400, 400]  # unknown clients: the error page
        assert statuses[3] == 429
        limited_response = await client(ip).get(AUTHORIZE)
        assert limited_response.status_code == 429
        assert "location" not in limited_response.headers  # never a redirect
        assert limited_response.headers["content-type"].startswith("text/html")
        assert 1 <= int(limited_response.headers["retry-after"]) <= 60
        assert "x-correlation-id" in {k.lower() for k in limited_response.headers}
        # Another address has its own budget.
        assert (await client(fresh_ip()).get(AUTHORIZE)).status_code == 400


async def test_authorize_is_limited_per_client(pg: PgInfo, redis_url: str) -> None:
    async with limited(pg, redis_url, authorize_per_client=2) as client:
        client_id = f"client-{uuid4().hex}"
        statuses = [
            (await client(fresh_ip()).get(AUTHORIZE, params={"client_id": client_id})).status_code
            for _ in range(3)
        ]
        assert statuses == [400, 400, 429]
        other = await client(fresh_ip()).get(AUTHORIZE, params={"client_id": f"x-{uuid4().hex}"})
        assert other.status_code == 400


async def test_requests_over_the_ip_limit_spend_no_client_budget(
    pg: PgInfo, redis_url: str
) -> None:
    async with limited(pg, redis_url, authorize_per_ip=1, authorize_per_client=2) as client:
        client_id = f"client-{uuid4().hex}"
        flooder = fresh_ip()
        for _ in range(5):
            await client(flooder).get(AUTHORIZE, params={"client_id": client_id})
        # The flood counted once against the client; two honest users still fit.
        first = await client(fresh_ip()).get(AUTHORIZE, params={"client_id": client_id})
        second = await client(fresh_ip()).get(AUTHORIZE, params={"client_id": client_id})
        assert (first.status_code, second.status_code) == (400, 429)


async def test_the_organization_form_shares_the_authorize_budget(
    pg: PgInfo, redis_url: str
) -> None:
    async with limited(pg, redis_url, authorize_per_ip=1) as client:
        ip = fresh_ip()
        assert (await client(ip).get(AUTHORIZE)).status_code == 400
        form = await client(ip).post(
            "/iam/authorize/organization",
            content="organization=x",
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        assert form.status_code == 429


async def test_callback_is_limited_per_source_ip(pg: PgInfo, redis_url: str) -> None:
    async with limited(pg, redis_url, callback_per_ip=2) as client:
        ip = fresh_ip()
        statuses = [(await client(ip).get(CALLBACK)).status_code for _ in range(3)]
        assert statuses == [400, 400, 429]


async def test_admin_is_limited_per_source_ip(
    pg: PgInfo, redis_url: str, platform: Platform, make_admin: AdminFactory
) -> None:
    headers = bearer(platform, make_admin("PLATFORM_ADMIN"))
    async with limited(pg, redis_url, admin_per_ip=2) as client:
        ip = fresh_ip()
        statuses = [(await client(ip).get(ME, headers=headers)).status_code for _ in range(3)]
        assert statuses == [200, 200, 429]
        response = await client(ip).get(ME, headers=headers)
        assert response.headers["content-type"] == "application/problem+json"
        assert response.json()["code"] == "RATE_LIMITED"
        assert "retry-after" in response.headers
        # Unauthenticated floods count too: they're limited before any token work.
        assert (await client(ip).get(ME)).status_code == 429


async def test_admin_is_limited_per_client_after_validation(
    pg: PgInfo, redis_url: str, platform: Platform, make_admin: AdminFactory
) -> None:
    client_id = f"console-{uuid4().hex[:8]}"
    headers = bearer(platform, make_admin("PLATFORM_ADMIN"), client_id=client_id)
    async with limited(pg, redis_url, admin_per_client=2) as client:
        # Forbidden here (client not allowed), but the requests still count.
        statuses = [
            (await client(fresh_ip()).get(ME, headers=headers)).status_code for _ in range(3)
        ]
        assert statuses == [403, 403, 429]
        # An invalid token never reaches the per-client counter.
        bogus = {"Authorization": "Bearer not.a.token"}
        assert (await client(fresh_ip()).get(ME, headers=bogus)).status_code == 401


async def test_forwarded_for_from_an_untrusted_peer_is_ignored(pg: PgInfo, redis_url: str) -> None:
    async with limited(pg, redis_url, authorize_per_ip=2) as client:
        ip = fresh_ip()
        statuses = [
            (await client(ip).get(AUTHORIZE, headers={"X-Forwarded-For": fresh_ip()})).status_code
            for _ in range(3)
        ]
        assert statuses == [400, 400, 429]


async def test_health_and_jwks_are_not_limited(pg: PgInfo, redis_url: str) -> None:
    async with limited(pg, redis_url, authorize_per_ip=1, admin_per_ip=1) as client:
        ip = fresh_ip()
        for _ in range(3):
            assert (await client(ip).get("/iam/jwks")).status_code == 200
            assert (await client(ip).get("/iam/health/live")).status_code == 200


async def test_counters_hold_digests_and_expire(pg: PgInfo, redis_url: str) -> None:
    async with limited(pg, redis_url) as client:
        ip = fresh_ip()
        await client(ip).get(AUTHORIZE, params={"client_id": "visible-client-id"})
    redis = Redis.from_url(redis_url)
    try:
        keys: list[Any] = list(redis.scan_iter("ciam:rl:*"))
        assert keys
        text = b" ".join(keys).decode()
        assert ip not in text and "visible-client-id" not in text
        assert all(0 < redis.ttl(k) <= 65 for k in keys)
    finally:
        redis.close()
