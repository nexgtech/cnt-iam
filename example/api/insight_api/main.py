"""Platform Insights API.

Run with ``uvicorn insight_api.main:create_app --factory --port 8100``.
All routes live under ``/insight-api``.
"""

import logging
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from insight_api.config import Settings, get_settings
from insight_api.metrics import ALL_TENANTS, MetricsStore, UnknownTenantError, load_metrics
from insight_api.models import Credential, DailySeries, Health, Service, Summary, Tenant

logger = logging.getLogger(__name__)
PREFIX = "/insight-api"


def problem(status: int, code: str, title: str) -> JSONResponse:
    """An RFC 9457 problem response with a stable code. Never echoes input."""
    return JSONResponse(
        {"status": status, "code": code, "title": title},
        status_code=status,
        media_type="application/problem+json",
    )


def get_store(request: Request) -> MetricsStore:
    """The metrics store created at startup."""
    store: MetricsStore = request.app.state.store
    return store


Store = Annotated[MetricsStore, Depends(get_store)]
TenantParam = Annotated[
    str,
    Query(pattern=r"^[a-z0-9-]{1,64}$", description="Tenant ID, or `all` for every tenant"),
]


def days_param(
    request: Request, days: Annotated[int, Query(ge=1, description="Range length")] = 30
) -> int:
    """Validate ``days`` against the data available (a full previous period is required)."""
    store: MetricsStore = request.app.state.store
    if days > store.max_days:
        raise RangeTooLongError(store.max_days)
    return days


class RangeTooLongError(ValueError):
    """``days`` exceeds what the data can compare against."""

    def __init__(self, max_days: int) -> None:
        super().__init__(max_days)
        self.max_days = max_days


Days = Annotated[int, Depends(days_param)]

router = APIRouter(prefix="/v1", tags=["metrics"])


@router.get("/tenants")
async def list_tenants(store: Store) -> list[Tenant]:
    """All tenants in the data set."""
    return store.data.tenants


@router.get("/metrics/summary")
async def metrics_summary(store: Store, days: Days, tenant: TenantParam = ALL_TENANTS) -> Summary:
    """Totals for the last ``days`` days and the previous period of the same length."""
    return store.summary(days, tenant)


@router.get("/metrics/daily")
async def metrics_daily(store: Store, days: Days, tenant: TenantParam = ALL_TENANTS) -> DailySeries:
    """Per-day metrics for the last ``days`` days."""
    return store.daily(days, tenant)


@router.get("/services")
async def list_services(store: Store) -> list[Service]:
    """Current health of each platform component."""
    return store.data.services


@router.get("/credentials")
async def list_credentials(store: Store, tenant: TenantParam = ALL_TENANTS) -> list[Credential]:
    """Client-secret expiry per tenant. Contains no secret values."""
    store.check_tenant(tenant)
    return [c for c in store.data.credentials if tenant == ALL_TENANTS or c.tenant == tenant]


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the application. Loads and validates the data file once."""
    settings = settings or get_settings()
    store = MetricsStore(load_metrics(settings.data_file))
    docs = settings.enable_docs
    app = FastAPI(
        title="Platform Insights API",
        version="0.1.0",
        description="Central IAM platform metrics (static sample data). No authentication yet.",
        docs_url=f"{PREFIX}/docs" if docs else None,
        redoc_url=None,
        openapi_url=f"{PREFIX}/openapi.json" if docs else None,
    )
    app.state.store = store

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET"],
        allow_headers=["Accept"],
        allow_credentials=False,
        max_age=600,
    )

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(UnknownTenantError)
    async def unknown_tenant(_request: Request, _exc: UnknownTenantError) -> JSONResponse:
        return problem(404, "TENANT_NOT_FOUND", "Tenant not found")

    @app.exception_handler(RangeTooLongError)
    async def range_too_long(_request: Request, exc: RangeTooLongError) -> JSONResponse:
        return problem(422, "RANGE_TOO_LONG", f"days must be at most {exc.max_days}")

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, exc: RequestValidationError) -> JSONResponse:
        fields = sorted({".".join(str(p) for p in e["loc"][1:]) for e in exc.errors()})
        return problem(422, "INVALID_REQUEST", f"Invalid parameter: {', '.join(fields)}")

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        codes = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED"}
        return problem(exc.status_code, codes.get(exc.status_code, "HTTP_ERROR"), "Request failed")

    @app.get(f"{PREFIX}/health", tags=["health"])
    async def health() -> Health:
        """Liveness, plus when the sample data was generated."""
        return Health(status="ok", data_generated_at=store.data.generated_at)

    app.include_router(router, prefix=PREFIX)
    logger.info("insight_api_ready", extra={"days_available": len(store.dates)})
    return app
