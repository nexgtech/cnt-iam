"""Per-IP (and, for /authorize, per-client) rate limits on protocol and admin paths (ADR-040).

Runs inside ``ProxyHeadersMiddleware``, so the client address is the real one
(only trusted proxies may set ``X-Forwarded-For``). The admin API's per-client
limit needs the validated token and lives in the admin authorizer.
"""

import logging
from dataclasses import dataclass
from urllib.parse import parse_qsl

from starlette.responses import Response
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.errors import problem
from app.core.rate_limit import Decision, RateLimiter, RateLimiterUnavailableError
from app.core.request_context import current_correlation_id
from app.protocol.pages import error_page

logger = logging.getLogger(__name__)

ADMIN_PREFIX = "/iam/api/v1/admin"
MAX_CLIENT_ID_KEY = 255


@dataclass(frozen=True, slots=True)
class RateLimits:
    """Per-minute limits (from settings)."""

    authorize_per_ip: int
    authorize_per_client: int
    callback_per_ip: int
    admin_per_ip: int


def _group(path: str) -> str | None:
    if path in ("/iam/authorize", "/iam/authorize/organization"):
        return "authorize"
    if path.startswith("/iam/callback/"):
        return "callback"
    if path == ADMIN_PREFIX or path.startswith(ADMIN_PREFIX + "/"):
        return "admin"
    return None


class RateLimitMiddleware:
    """Reject over-limit requests with 429 before any work is done."""

    def __init__(self, app: ASGIApp, *, limiter: RateLimiter, limits: RateLimits) -> None:
        self.app = app
        self._limiter = limiter
        self._limits = limits

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle one ASGI call."""
        group = _group(scope.get("path", "")) if scope["type"] == "http" else None
        if group is None:
            await self.app(scope, receive, send)
            return
        response = await self._check(scope, group)
        if response is None:
            await self.app(scope, receive, send)
        else:
            await response(scope, receive, send)

    async def _check(self, scope: Scope, group: str) -> Response | None:
        client = scope.get("client")
        ip = client[0] if client else "unknown"
        kind = "ip"
        try:
            decision = await self._limiter.hit(f"{group}:ip", ip, self._ip_limit(group))
            client_id = _client_id(scope) if group == "authorize" else None
            if decision.allowed and client_id is not None:
                # Counted only when the IP is under its limit (ADR-040).
                kind = "client"
                decision = await self._limiter.hit(
                    "authorize:client", client_id, self._limits.authorize_per_client
                )
        except RateLimiterUnavailableError as exc:
            return _limiter_down(group, str(exc))
        if decision.allowed:
            return None
        logger.warning("rate limit exceeded", extra={"group": group, "limit_type": kind})
        return self._too_many(group, decision)

    def _ip_limit(self, group: str) -> int:
        return {
            "authorize": self._limits.authorize_per_ip,
            "callback": self._limits.callback_per_ip,
            "admin": self._limits.admin_per_ip,
        }[group]

    @staticmethod
    def _too_many(group: str, decision: Decision) -> Response:
        if group == "admin":
            response: Response = problem(
                429, "RATE_LIMITED", "Too many requests. Retry after the time given."
            )
        else:
            response = error_page(current_correlation_id(), status=429)
        response.headers["Retry-After"] = str(decision.retry_after)
        return response


def _limiter_down(group: str, reason: str) -> Response | None:
    """ADR-040: the admin API fails open (still authorized online); protocol paths fail closed."""
    if group == "admin":
        logger.error("rate limiter unavailable; admin request allowed", extra={"reason": reason})
        return None
    logger.error("rate limiter unavailable; request refused", extra={"reason": reason})
    response = error_page(current_correlation_id(), status=503)
    response.headers["Retry-After"] = "5"
    return response


def _client_id(scope: Scope) -> str | None:
    query: bytes = scope.get("query_string", b"")
    raw = query.decode("latin-1")
    for name, value in parse_qsl(raw, keep_blank_values=False):
        if name == "client_id":
            return value[:MAX_CLIENT_ID_KEY]
    return None
