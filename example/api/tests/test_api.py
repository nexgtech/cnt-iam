from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from insight_api.config import Settings
from insight_api.main import create_app
from insight_api.metrics import load_metrics

BASE = "/insight-api"


@pytest.fixture(scope="module")
def client() -> Iterator[TestClient]:
    with TestClient(create_app(Settings())) as c:
        yield c


def get_json(client: TestClient, path: str, status: int = 200) -> Any:
    response = client.get(BASE + path)
    assert response.status_code == status, response.text
    return response.json()


def test_health(client: TestClient) -> None:
    body = get_json(client, "/health")
    assert body == {"status": "ok", "dataGeneratedAt": "2026-11-29T06:00:00Z"}


def test_tenants(client: TestClient) -> None:
    ids = [t["id"] for t in get_json(client, "/v1/tenants")]
    assert ids == ["nexgtech", "acme", "globex", "initech"]


def test_summary_matches_the_ui_and_is_internally_consistent(client: TestClient) -> None:
    s = get_json(client, "/v1/metrics/summary?days=30")
    cur = s["current"]
    # Same figures the Platform Insights UI shows for "Last 30 days, All tenants".
    assert (cur["success"], cur["failed"], cur["signIns"]) == (301_803, 5_814, 307_617)
    assert s["period"] == {"from": "2026-10-30", "to": "2026-11-28"}
    assert s["previousPeriod"] == {"from": "2026-09-30", "to": "2026-10-29"}
    assert sum(t["value"] for t in s["signInsByTenant"]) == cur["signIns"]
    assert sum(f["value"] for f in s["failuresByReason"]) == cur["failed"]
    assert s["assurance"]["mfa"] + s["assurance"]["password"] == cur["success"]
    assert cur["successRate"] == pytest.approx(cur["success"] / cur["signIns"])
    values = [f["value"] for f in s["failuresByReason"]]
    assert values == sorted(values, reverse=True)
    assert s["failuresByReason"][0]["label"] == "Invalid or expired code"


def test_summary_for_one_tenant(client: TestClient) -> None:
    s = get_json(client, "/v1/metrics/summary?days=7&tenant=globex")
    assert s["tenant"] == "globex"
    assert [t["id"] for t in s["signInsByTenant"]] == ["globex"]
    total = get_json(client, "/v1/metrics/summary?days=7")["current"]["signIns"]
    assert s["current"]["signIns"] < total


def test_daily_series(client: TestClient) -> None:
    d = get_json(client, "/v1/metrics/daily?days=30")
    points = d["points"]
    assert len(points) == 30
    assert [p["date"] for p in points] == sorted(p["date"] for p in points)
    assert set(points[0]["tokens"]) == {"authorization_code", "refresh_token", "client_credentials"}
    summary = get_json(client, "/v1/metrics/summary?days=30")
    assert sum(p["signIns"] for p in points) == summary["current"]["signIns"]
    assert max(p["activeUsers"] for p in points) == summary["current"]["peakActiveUsers"]


def test_services_and_credentials(client: TestClient) -> None:
    services = get_json(client, "/v1/services")
    assert {s["status"] for s in services} <= {"good", "warning", "serious", "critical"}
    assert "latencyP95Ms" in services[0]
    creds = get_json(client, "/v1/credentials?tenant=acme")
    assert [c["tenant"] for c in creds] == ["acme"]
    assert len(get_json(client, "/v1/credentials")) == 4


@pytest.mark.parametrize(
    ("path", "status", "code"),
    [
        ("/v1/metrics/summary?tenant=unknown", 404, "TENANT_NOT_FOUND"),
        ("/v1/metrics/daily?tenant=unknown", 404, "TENANT_NOT_FOUND"),
        ("/v1/credentials?tenant=unknown", 404, "TENANT_NOT_FOUND"),
        ("/v1/metrics/summary?tenant=Bad%20Value", 422, "INVALID_REQUEST"),
        ("/v1/metrics/summary?days=0", 422, "INVALID_REQUEST"),
        ("/v1/metrics/summary?days=abc", 422, "INVALID_REQUEST"),
        ("/v1/metrics/summary?days=91", 422, "RANGE_TOO_LONG"),
        ("/v1/nope", 404, "NOT_FOUND"),
    ],
)
def test_errors_are_problem_json_without_echoing_input(
    client: TestClient, path: str, status: int, code: str
) -> None:
    response = client.get(BASE + path)
    assert response.status_code == status
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["code"] == code
    assert "unknown" not in response.text and "Bad Value" not in response.text


def test_only_get_is_allowed(client: TestClient) -> None:
    response = client.post(BASE + "/v1/tenants")
    assert response.status_code == 405
    assert response.json()["code"] == "METHOD_NOT_ALLOWED"


def test_cors_allows_the_ui_origin_only(client: TestClient) -> None:
    def preflight(origin: str) -> str | None:
        value: str | None = client.options(
            BASE + "/v1/tenants",
            headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
        ).headers.get("access-control-allow-origin")
        return value

    assert preflight("http://localhost:3000") == "http://localhost:3000"
    assert preflight("https://evil.example") is None


def test_security_headers(client: TestClient) -> None:
    response = client.get(BASE + "/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"


def test_docs_can_be_disabled() -> None:
    with TestClient(create_app(Settings(enable_docs=False))) as c:
        assert c.get(BASE + "/docs").status_code == 404
        assert c.get(BASE + "/openapi.json").status_code == 404
    with TestClient(create_app(Settings())) as c:
        assert c.get(BASE + "/openapi.json").status_code == 200


def test_invalid_data_file_fails_startup(tmp_path: Path) -> None:
    bad = tmp_path / "metrics.json"
    bad.write_text('{"generatedAt": "2026-01-01T00:00:00Z"}')
    with pytest.raises(ValidationError):
        load_metrics(bad)
