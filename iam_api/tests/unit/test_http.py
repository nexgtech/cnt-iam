"""HTTP behaviour: health probes, correlation IDs, security headers, error bodies."""

from collections.abc import AsyncIterator
from uuid import UUID

import httpx
import pytest
from fastapi import FastAPI
from pydantic import BaseModel, SecretStr

from app.core.config import Environment
from app.core.errors import PROBLEM_JSON, ApiError
from app.main import create_app
from tests.conftest import make_settings

# Deployed environments require TLS to PostgreSQL and Redis.
DEPLOYED: dict[str, object] = {
    "postgres_sslmode": "verify-full",
    "redis_url": SecretStr("rediss://cache.internal:6380/0"),
    "iam_issuer": "https://iam.example.com/iam",
    "trusted_proxies": "10.0.0.0/8",
    "admin_client_ids": "admin-console",
}


class FakeProbe:
    def __init__(self, *, ready: bool) -> None:
        self.ready = ready

    async def is_ready(self) -> bool:
        return self.ready


class Payload(BaseModel):
    count: int


def build_app(**settings_overrides: object) -> FastAPI:
    app = create_app(make_settings(**settings_overrides))
    app.state.readiness_probes = (FakeProbe(ready=True), FakeProbe(ready=True))

    @app.get("/iam/api/v1/test/boom")
    async def boom() -> None:
        raise RuntimeError("internal detail: password=hunter2")

    @app.get("/iam/api/v1/test/forbidden")
    async def forbidden() -> None:
        raise ApiError(403, "TENANT_ACCESS_DENIED", "The requested operation is not permitted.")

    @app.post("/iam/api/v1/test/echo")
    async def echo(payload: Payload) -> Payload:
        return payload

    return app


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=build_app(), raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


async def test_liveness(client: httpx.AsyncClient) -> None:
    response = await client.get("/iam/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


async def test_readiness_ok_when_all_dependencies_ready(client: httpx.AsyncClient) -> None:
    response = await client.get("/iam/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


async def test_readiness_503_without_details_when_a_dependency_fails() -> None:
    app = build_app()
    app.state.readiness_probes = (FakeProbe(ready=True), FakeProbe(ready=False))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        response = await c.get("/iam/health/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable"}


async def test_correlation_id_is_generated(client: httpx.AsyncClient) -> None:
    response = await client.get("/iam/health/live")
    UUID(response.headers["x-correlation-id"])


async def test_valid_incoming_correlation_id_is_propagated(client: httpx.AsyncClient) -> None:
    incoming = "5f0c4e1a-2b3c-4d5e-8f90-a1b2c3d4e5f6"
    response = await client.get("/iam/health/live", headers={"X-Correlation-ID": incoming})
    assert response.headers["x-correlation-id"] == incoming


@pytest.mark.parametrize("bad", ["not-a-uuid", "x" * 500, "id\r\nInjected: header"])
async def test_invalid_incoming_correlation_id_is_replaced(
    client: httpx.AsyncClient, bad: str
) -> None:
    response = await client.get(
        "/iam/health/live", headers=[(b"x-correlation-id", bad.encode("latin-1"))]
    )
    assert response.headers["x-correlation-id"] != bad
    UUID(response.headers["x-correlation-id"])


async def test_security_headers_present(client: httpx.AsyncClient) -> None:
    headers = (await client.get("/iam/health/live")).headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cache-control"] == "no-store"
    assert "default-src 'none'" in headers["content-security-policy"]
    assert "strict-transport-security" not in headers  # local only


async def test_hsts_outside_local() -> None:
    app = build_app(**DEPLOYED, environment=Environment.STAGING)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        response = await c.get("/iam/health/live")
    assert response.headers["strict-transport-security"].startswith("max-age=")


async def test_unknown_route_returns_problem_json(client: httpx.AsyncClient) -> None:
    response = await client.get("/iam/nope")
    assert response.status_code == 404
    assert response.headers["content-type"] == PROBLEM_JSON
    body = response.json()
    assert body["code"] == "NOT_FOUND"
    assert body["correlation_id"] == response.headers["x-correlation-id"]


async def test_api_error_is_rendered_with_stable_code(client: httpx.AsyncClient) -> None:
    response = await client.get("/iam/api/v1/test/forbidden")
    assert response.status_code == 403
    assert response.json()["code"] == "TENANT_ACCESS_DENIED"


async def test_validation_error_does_not_echo_input(client: httpx.AsyncClient) -> None:
    response = await client.post("/iam/api/v1/test/echo", json={"count": "secret-value"})
    assert response.status_code == 422
    body = response.json()
    assert body["code"] == "VALIDATION_FAILED"
    assert body["errors"] == [{"location": "body.count", "type": "int_parsing"}]
    assert "secret-value" not in response.text


async def test_unhandled_error_is_generic_and_keeps_headers(client: httpx.AsyncClient) -> None:
    response = await client.get("/iam/api/v1/test/boom")
    assert response.status_code == 500
    assert response.headers["content-type"] == PROBLEM_JSON
    assert "hunter2" not in response.text
    assert "internal detail" not in response.text
    assert response.json()["code"] == "INTERNAL_ERROR"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.json()["correlation_id"] == response.headers["x-correlation-id"]


async def test_docs_disabled_by_default(client: httpx.AsyncClient) -> None:
    assert (await client.get("/iam/docs")).status_code == 404
    assert (await client.get("/iam/openapi.json")).status_code == 404


async def test_docs_enabled_locally_without_strict_csp() -> None:
    app = build_app(enable_api_docs=True)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        response = await c.get("/iam/docs")
    assert response.status_code == 200
    assert "content-security-policy" not in response.headers


async def test_docs_never_enabled_outside_local() -> None:
    app = build_app(**DEPLOYED, enable_api_docs=True, environment=Environment.PRODUCTION)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        assert (await c.get("/iam/docs")).status_code == 404
