"""Per-request context propagated through ``contextvars``."""

from contextvars import ContextVar

correlation_id_var: ContextVar[str | None] = ContextVar("correlation_id", default=None)


def current_correlation_id() -> str | None:
    """Return the correlation ID of the request being handled, if any."""
    return correlation_id_var.get()
