"""Correlation ID propagation (BRD FR-AUD-007, SDD §17)."""

from uuid import UUID, uuid4

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.request_context import correlation_id_var

CORRELATION_HEADER = "x-correlation-id"


def _parse_incoming(scope: Scope) -> str | None:
    for name, value in scope.get("headers", ()):
        if name == CORRELATION_HEADER.encode():
            try:
                # Accept only canonical UUIDs; anything else (log injection,
                # oversized values) is replaced with a fresh ID.
                return str(UUID(value.decode("ascii")))
            except (ValueError, UnicodeDecodeError):
                return None
    return None


class CorrelationIdMiddleware:
    """Assign every request a correlation ID and return it in the response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle one ASGI call."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        correlation_id = _parse_incoming(scope) or str(uuid4())
        token = correlation_id_var.set(correlation_id)

        async def send_with_header(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)[CORRELATION_HEADER] = correlation_id
            await send(message)

        try:
            await self.app(scope, receive, send_with_header)
        finally:
            correlation_id_var.reset(token)
