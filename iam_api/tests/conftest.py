"""Shared test helpers."""

from typing import Any

import pytest
from pydantic import SecretStr

from app.core.config import Environment, Settings


def make_settings(**overrides: Any) -> Settings:
    """Settings for tests; never reads the real environment."""
    values: dict[str, Any] = {
        "environment": Environment.LOCAL,
        "postgres_host": "127.0.0.1",
        "postgres_port": 1,
        "postgres_password": SecretStr("unit-test-password"),
        "postgres_sslmode": "disable",
        "redis_url": SecretStr("redis://127.0.0.1:1/0"),
        "db_connect_timeout_seconds": 1.0,
        "redis_timeout_seconds": 0.5,
        "iam_issuer": "http://localhost:8000/iam",
        "admin_client_ids": "admin-console,dev-admin-console",
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def settings() -> Settings:
    """Default test settings."""
    return make_settings()
