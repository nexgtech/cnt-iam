"""Log redaction: credentials must never reach logs."""

import json
import logging

import pytest

from app.core.logging import REDACTED, JsonFormatter, configure_logging, redact
from app.core.request_context import correlation_id_var


def _record(msg: str, **extra: object) -> logging.LogRecord:
    record = logging.LogRecord("test", logging.INFO, __file__, 1, msg, None, None)
    for key, value in extra.items():
        setattr(record, key, value)
    return record


@pytest.mark.parametrize(
    "key",
    [
        "authorization",
        "Cookie",
        "refresh_token",
        "client_secret",
        "password",
        "code_verifier",
        "client_assertion",
        "code",
        "private_key",
        "session_id",
    ],
)
def test_sensitive_keys_are_redacted(key: str) -> None:
    assert redact({key: "value"}) == {key: REDACTED}


def test_nested_structures_are_redacted() -> None:
    data = {"request": {"headers": {"Authorization": "Bearer abc"}, "items": [{"token": "t"}]}}
    assert redact(data) == {
        "request": {"headers": {"Authorization": REDACTED}, "items": [{"token": REDACTED}]}
    }


def test_bearer_and_jwt_values_in_text_are_redacted() -> None:
    jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"
    text = redact(f"got Bearer abc.def and {jwt} here")
    assert "abc.def" not in text
    assert jwt not in text
    assert text.count(REDACTED) == 2


def test_non_sensitive_values_are_kept() -> None:
    assert redact({"tenant_id": "t-1", "count": 3}) == {"tenant_id": "t-1", "count": 3}


def test_formatter_emits_json_with_correlation_and_redacted_extras() -> None:
    formatter = JsonFormatter(service="svc", environment="local")
    token = correlation_id_var.set("11111111-1111-1111-1111-111111111111")
    try:
        line = formatter.format(_record("login for Bearer xyz", client_secret="s", tenant="a"))
    finally:
        correlation_id_var.reset(token)
    payload = json.loads(line)
    assert payload["service"] == "svc"
    assert payload["correlation_id"] == "11111111-1111-1111-1111-111111111111"
    assert payload["client_secret"] == REDACTED
    assert payload["tenant"] == "a"
    assert "xyz" not in payload["message"]


def test_formatter_redacts_exception_text() -> None:
    formatter = JsonFormatter(service="svc", environment="local")
    try:
        raise ValueError("bad Bearer leaked-token")  # noqa: TRY301
    except ValueError:
        record = logging.LogRecord(
            "t", logging.ERROR, __file__, 1, "boom", None, exc_info=__import__("sys").exc_info()
        )
    payload = json.loads(formatter.format(record))
    assert "leaked-token" not in payload["exception"]


def test_configure_logging_installs_json_and_disables_access_log() -> None:
    configure_logging("WARNING", "local")
    root = logging.getLogger()
    assert len(root.handlers) == 1
    assert isinstance(root.handlers[0].formatter, JsonFormatter)
    assert root.level == logging.WARNING
    assert logging.getLogger("uvicorn.access").disabled
