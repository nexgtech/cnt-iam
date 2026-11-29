"""Settings from environment variables prefixed ``INSIGHT_``."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

from insight_api.metrics import DEFAULT_DATA_FILE


class Settings(BaseSettings):
    """API settings.

    Attributes:
        data_file: Metrics JSON file to serve.
        cors_origins: Browser origins allowed to call the API (the Platform Insights UI).
        enable_docs: Serve /docs and /openapi.json.
    """

    model_config = SettingsConfigDict(env_prefix="INSIGHT_", extra="ignore")

    data_file: Path = DEFAULT_DATA_FILE
    cors_origins: list[str] = ["http://localhost:3000", "http://localhost:4173"]
    enable_docs: bool = True


@lru_cache
def get_settings() -> Settings:
    """Settings loaded once per process."""
    return Settings()
