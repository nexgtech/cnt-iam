# Platform Insights API

A small FastAPI service that serves the Central IAM platform metrics behind the Platform Insights UI (`example/ui`). The data is **static sample data** in `insight_api/data/platform-metrics.json`; this is the only copy, and the UI reads it through this API. There is no database and **no authentication yet**.

```sh
cd example/api
uv sync
uv run uvicorn insight_api.main:create_app --factory --port 8100
```

- API: http://localhost:8100/insight-api/
- Interactive docs: http://localhost:8100/insight-api/docs

Port 8100 avoids the Central IAM API on 8000.

## Endpoints

All are `GET`. JSON uses camelCase, like the UI. Errors are `application/problem+json` with a stable `code` and never echo the request.

| Path | Returns |
|---|---|
| `/insight-api/health` | `{"status": "ok", "dataGeneratedAt": …}` |
| `/insight-api/v1/tenants` | Tenants (id, name, users) |
| `/insight-api/v1/metrics/summary?days=30&tenant=all` | Totals for the last `days` days and the previous period of the same length (for deltas), failures by reason, sign-ins by tenant, MFA vs password |
| `/insight-api/v1/metrics/daily?days=30&tenant=all` | One point per day: sign-ins, failures, success rate, tokens by grant type, active users, MFA share, token p95 |
| `/insight-api/v1/services` | Current health of each platform component |
| `/insight-api/v1/credentials?tenant=all` | Client-secret expiry per tenant (no secret values) |

Parameters:
- `days`: 1–90. The data holds 180 days, so a range can always be compared with the one before it. Longer ranges get `422 RANGE_TOO_LONG`.
- `tenant`: `all` (default) or a tenant ID. An unknown tenant gets `404 TENANT_NOT_FOUND`; a malformed one gets `422 INVALID_REQUEST`.

## Configuration

Environment variables, all optional:

| Variable | Default | Purpose |
|---|---|---|
| `INSIGHT_DATA_FILE` | bundled sample file | Metrics JSON to serve. Validated at startup; a malformed file stops the app. |
| `INSIGHT_CORS_ORIGINS` | `["http://localhost:3000","http://localhost:4173"]` | Browser origins allowed to call the API directly. The UI normally goes through its Vite proxy (same origin), so this only matters if the browser calls the API's own URL. GET only, no credentials. |
| `INSIGHT_ENABLE_DOCS` | `true` | Serve `/insight-api/docs` and `/insight-api/openapi.json`. |

## Development

```sh
uv run ruff check . && uv run ruff format --check .
uv run mypy                    # --strict
uv run pytest --cov            # 19 tests, coverage ≥ 90%
```

The tests check that the API's figures match what the UI shows for the same filter (for example, the last 30 days across all tenants: 301,803 successful and 5,814 failed sign-ins), plus error handling, CORS and headers.

## Layout

| Path | Contents |
|---|---|
| `insight_api/main.py` | App factory, routes, error handling, CORS, security headers |
| `insight_api/metrics.py` | Loads the data once and aggregates it (pure functions) |
| `insight_api/models.py` | Pydantic models for the data file and responses |
| `insight_api/config.py` | Settings (`INSIGHT_*`) |
| `tests/test_api.py` | API tests |

## Next steps

- Protect the API with Central IAM access tokens (RS256 `at+jwt`, audience check) when the token service exists.
- Replace the JSON file with real metrics from Central IAM's auth and audit events.
