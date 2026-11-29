"""Structured error responses (RFC 9457 problem details; Blueprint §17).

Protocol endpoints (``/iam/token`` etc.) will use OAuth error bodies (RFC 6749
§5.2) instead; this module covers the management API and framework errors.
Responses never echo submitted values, internal exceptions or stack traces.
"""

import logging
from http import HTTPStatus
from typing import Any

import psycopg
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.request_context import current_correlation_id

logger = logging.getLogger(__name__)

PROBLEM_JSON = "application/problem+json"
_ERROR_TYPE_BASE = "https://iam.example.com/errors/"


class ApiError(Exception):
    """An expected, client-safe error with a stable machine-readable code."""

    def __init__(
        self, status: int, code: str, detail: str, headers: dict[str, str] | None = None
    ) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail
        self.headers = headers or {}


def precondition_failed() -> ApiError:
    """Optimistic-concurrency failure: the resource changed since the client read it."""
    return ApiError(
        412,
        "PRECONDITION_FAILED",
        "The resource has changed since it was read. Fetch it again and retry.",
    )


def problem(
    status: int, code: str, detail: str, extra: dict[str, Any] | None = None
) -> JSONResponse:
    """Build a problem-details response carrying the request's correlation ID."""
    body: dict[str, Any] = {
        "type": _ERROR_TYPE_BASE + code.lower().replace("_", "-"),
        "title": HTTPStatus(status).phrase,
        "status": status,
        "code": code,
        "detail": detail,
        "correlation_id": current_correlation_id(),
    }
    if extra:
        body.update(extra)
    return JSONResponse(status_code=status, content=body, media_type=PROBLEM_JSON)


async def _api_error(_: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, ApiError):  # pragma: no cover - registered only for ApiError
        raise exc
    response = problem(exc.status, exc.code, exc.detail)
    response.headers.update(exc.headers)
    return response


async def _http_error(_: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, StarletteHTTPException):  # pragma: no cover - registered for type
        raise exc
    status = HTTPStatus(exc.status_code)
    # Framework messages (e.g. "Not Found") are safe; never echo arbitrary detail objects.
    detail = exc.detail if isinstance(exc.detail, str) else status.phrase
    response = problem(status.value, status.name, detail)
    if exc.headers:
        response.headers.update(exc.headers)
    return response


async def _validation_error(_: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RequestValidationError):  # pragma: no cover - registered for type
        raise exc
    # Report field locations and error types only; never the submitted values.
    fields = [
        {"location": ".".join(str(part) for part in err.get("loc", ())), "type": err.get("type")}
        for err in exc.errors()
    ]
    return problem(422, "VALIDATION_FAILED", "The request is not valid.", {"errors": fields})


async def _database_unavailable(_: Request, exc: Exception) -> JSONResponse:
    # Pool exhausted (PoolTimeout), database unreachable, server restart or a
    # statement timeout: a transient dependency failure, not a server bug.
    logger.warning("database unavailable", extra={"error": type(exc).__name__})
    response = problem(
        503, "SERVICE_UNAVAILABLE", "The service is temporarily unavailable. Retry shortly."
    )
    response.headers["Retry-After"] = "5"
    return response


def install_error_handlers(app: FastAPI) -> None:
    """Register handlers for expected errors.

    Unexpected exceptions are handled by ``UnhandledErrorMiddleware`` so that the
    500 response still passes through the correlation and security-header middleware.
    """
    app.add_exception_handler(ApiError, _api_error)
    app.add_exception_handler(StarletteHTTPException, _http_error)
    app.add_exception_handler(RequestValidationError, _validation_error)
    # psycopg_pool.PoolTimeout subclasses psycopg.OperationalError.
    app.add_exception_handler(psycopg.OperationalError, _database_unavailable)
