"""Structured JSON logging with mandatory redaction of credentials."""

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any, Final

from app.core.request_context import current_correlation_id

REDACTED: Final = "[REDACTED]"

# Keys whose values are never logged (BRD §13.2, SDD §17).
_SENSITIVE_KEY = re.compile(
    r"(authorization|cookie|password|passwd|secret|token|assertion|code_verifier|"
    r"private_key|api_key|credential|session_id|^code$)",
    re.IGNORECASE,
)
# Bearer/JWT-looking values embedded in free text.
_SENSITIVE_VALUE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._~+/=-]+|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)"
)

_RESERVED = frozenset(
    vars(logging.LogRecord("", 0, "", 0, "", None, None)).keys()
    | {"message", "asctime", "color_message"}  # color_message: uvicorn's ANSI duplicate
)


def redact(value: Any, key: str | None = None) -> Any:
    """Recursively redact sensitive keys and token-like strings."""
    if key is not None and _SENSITIVE_KEY.search(key):
        return REDACTED
    if isinstance(value, dict):
        return {str(k): redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return _SENSITIVE_VALUE.sub(REDACTED, value)
    return value


class JsonFormatter(logging.Formatter):
    """Render records as single-line JSON with redaction applied."""

    def __init__(self, service: str, environment: str) -> None:
        super().__init__()
        self._service = service
        self._environment = environment

    def format(self, record: logging.LogRecord) -> str:
        """Format one record."""
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "service": self._service,
            "environment": self._environment,
            "message": redact(record.getMessage()),
        }
        correlation_id = current_correlation_id()
        if correlation_id is not None:
            payload["correlation_id"] = correlation_id
        extras = {k: v for k, v in vars(record).items() if k not in _RESERVED}
        payload.update(redact(extras))
        if record.exc_info:
            payload["exception"] = redact(self.formatException(record.exc_info))
        return json.dumps(payload, default=str, separators=(",", ":"))


def configure_logging(level: str, environment: str) -> None:
    """Install the JSON handler on the root logger (idempotent)."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(service="central-iam-api", environment=environment))
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
    # Uvicorn's access log records full URLs (query strings can carry codes); disable it.
    logging.getLogger("uvicorn.access").disabled = True
    for name in ("uvicorn", "uvicorn.error"):
        logging.getLogger(name).handlers = []
        logging.getLogger(name).propagate = True
