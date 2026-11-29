"""Hardening: body limits, trusted proxies, 503 on database outage, new settings rules."""

from collections.abc import AsyncIterator
from typing import Any

import httpx
import psycopg
import pytest
from fastapi import FastAPI, Request
from psycopg_pool import PoolTimeout
from pydantic import SecretStr, ValidationError

from app.core.config import Environment
from app.main import create_app
from tests.conftest import make_settings


class _Ready:
    async def is_ready(self) -> bool:
        return True


def build(**overrides: Any) -> FastAPI:
    app = create_app(make_settings(**overrides))
    app.state.readiness_probes = (_Ready(),)

    @app.post("/iam/api/v1/test/echo")
    async def echo(request: Request) -> dict[str, int]:
        return {"bytes": len(await request.body())}

    @app.get("/iam/api/v1/test/client")
    async def client_ip(request: Request) -> dict[str, str | None]:
        return {
            "host": request.client.host if request.client else None,
            "scheme": request.url.scheme,
        }

    @app.get("/iam/api/v1/test/db-down")
    async def db_down() -> None:
        raise psycopg.OperationalError("connection refused")

    @app.get("/iam/api/v1/test/pool-timeout")
    async def pool_timeout() -> None:
        raise PoolTimeout("couldn't get a connection after 5.00 sec")

    return app


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(
        app=build(max_request_body_bytes=2048), client=("203.0.113.9", 1234)
    )
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


# --- Body size


async def test_body_within_limit(client: httpx.AsyncClient) -> None:
    response = await client.post("/iam/api/v1/test/echo", content=b"x" * 2048)
    assert response.status_code == 200
    assert response.json() == {"bytes": 2048}


async def test_declared_oversized_body_is_rejected(client: httpx.AsyncClient) -> None:
    response = await client.post("/iam/api/v1/test/echo", content=b"x" * 2049)
    assert response.status_code == 413
    assert response.json()["code"] == "PAYLOAD_TOO_LARGE"
    assert response.headers["x-content-type-options"] == "nosniff"  # still gets security headers
    assert "x-correlation-id" in response.headers


async def test_streamed_oversized_body_is_rejected(client: httpx.AsyncClient) -> None:
    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(5):
            yield b"y" * 1000

    response = await client.post("/iam/api/v1/test/echo", content=chunks())  # chunked, no length
    assert response.status_code == 413


@pytest.mark.parametrize("value", ["abc", "-1", "1e3"])
async def test_malformed_content_length(client: httpx.AsyncClient, value: str) -> None:
    response = await client.post(
        "/iam/api/v1/test/echo", content=b"x", headers={"content-length": value}
    )
    assert response.status_code == 400
    assert response.json()["code"] == "INVALID_CONTENT_LENGTH"


# --- Trusted proxies


async def test_forwarded_headers_from_untrusted_client_are_ignored(
    client: httpx.AsyncClient,
) -> None:
    response = await client.get(
        "/iam/api/v1/test/client",
        headers={"X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https"},
    )
    assert response.json() == {"host": "203.0.113.9", "scheme": "http"}


async def test_forwarded_headers_from_trusted_proxy_are_used() -> None:
    app = build(trusted_proxies="10.0.0.0/8")
    transport = httpx.ASGITransport(app=app, client=("10.1.2.3", 4444))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        response = await c.get(
            "/iam/api/v1/test/client",
            headers={"X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https"},
        )
    assert response.json() == {"host": "198.51.100.7", "scheme": "https"}


# --- Database outage


@pytest.mark.parametrize("path", ["db-down", "pool-timeout"])
async def test_database_outage_is_503(client: httpx.AsyncClient, path: str) -> None:
    response = await client.get(f"/iam/api/v1/test/{path}")
    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
    body = response.json()
    assert body["code"] == "SERVICE_UNAVAILABLE"
    assert "refused" not in response.text and "sec" not in body["detail"]  # no internals


# --- Settings


DEPLOYED: dict[str, Any] = {
    "environment": Environment.PRODUCTION,
    "postgres_sslmode": "verify-full",
    "redis_url": SecretStr("rediss://cache:6380/0"),
    "iam_issuer": "https://iam.example.com/iam",
    "trusted_proxies": "10.0.0.0/8",
    "admin_client_ids": "admin-console",
}


@pytest.mark.parametrize("missing", ["trusted_proxies", "admin_client_ids"])
def test_deployed_requires_proxies_and_admin_clients(missing: str) -> None:
    with pytest.raises(ValidationError, match=missing.upper()):
        make_settings(**{**DEPLOYED, missing: None})


@pytest.mark.parametrize("value", ["*", "10.0.0.1,*"])
def test_wildcard_proxies_rejected(value: str) -> None:
    with pytest.raises(ValidationError, match="never"):
        make_settings(trusted_proxies=value)


def test_csv_settings_are_normalised() -> None:
    settings = make_settings(
        **{**DEPLOYED, "trusted_proxies": " 10.0.0.0/8 , ,192.168.1.1 ", "admin_client_ids": "a, b"}
    )
    assert settings.trusted_proxy_list == ["10.0.0.0/8", "192.168.1.1"]
    assert settings.admin_client_id_set == {"a", "b"}


def test_local_defaults() -> None:
    settings = make_settings(admin_client_ids=None)
    assert settings.trusted_proxy_list == ["127.0.0.1"]
    assert settings.admin_client_id_set == {"dev-admin-console"}


@pytest.mark.parametrize("value", [100, 20 * 1024 * 1024])
def test_body_limit_bounds(value: int) -> None:
    with pytest.raises(ValidationError):
        make_settings(max_request_body_bytes=value)
