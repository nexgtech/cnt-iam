"""Reject oversized request bodies with 413 (Blueprint §15.1).

Checks ``Content-Length`` up front, and also counts streamed (chunked) bodies
as they are read, so a client cannot bypass the limit by omitting the header.
"""

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.errors import problem


class _BodyTooLargeError(Exception):
    pass


class RequestBodyLimitMiddleware:
    """Enforce a maximum request body size."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self._max = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle one ASGI call."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = _content_length(scope)
        if declared == -1:
            await problem(400, "INVALID_CONTENT_LENGTH", "Content-Length is not valid.")(
                scope, receive, send
            )
            return
        if declared is not None and declared > self._max:
            await self._too_large(scope, receive, send)
            return

        received = 0
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self._max:
                    raise _BodyTooLargeError
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLargeError:
            if response_started:
                raise
            await self._too_large(scope, receive, send)

    async def _too_large(self, scope: Scope, receive: Receive, send: Send) -> None:
        await problem(413, "PAYLOAD_TOO_LARGE", f"The request body exceeds {self._max} bytes.")(
            scope, receive, send
        )


def _content_length(scope: Scope) -> int | None:
    """Declared length; ``None`` if absent, ``-1`` if malformed or duplicated."""
    values = [v for k, v in scope.get("headers", ()) if k == b"content-length"]
    if not values:
        return None
    if len(values) > 1 or not values[0].isdigit():
        return -1
    return int(values[0])
