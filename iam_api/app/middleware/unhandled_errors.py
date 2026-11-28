"""Turn unexpected exceptions into a generic 500 inside the middleware stack.

Starlette's own ``ServerErrorMiddleware`` sits outside user middleware, so its
500 responses would bypass correlation and security headers. Catching here
keeps every response consistent and never exposes exception details.
"""

import logging

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.errors import problem

logger = logging.getLogger(__name__)


class UnhandledErrorMiddleware:
    """Log unexpected exceptions and return a problem-details 500."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle one ASGI call."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        response_started = False

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        except Exception:
            logger.exception("unhandled exception")
            if response_started:
                raise
            await problem(500, "INTERNAL_ERROR", "An unexpected error occurred.")(
                scope, receive, send
            )
