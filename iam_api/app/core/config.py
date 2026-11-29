"""Typed application settings loaded from the environment."""

import re
from enum import StrEnum
from functools import lru_cache
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Database roles the API must never use or be a member of: they own the schema,
# can bypass RLS, or write audit/partition state (DDD v3.0 §8). The service
# connects only as a least-privilege runtime login. app.core.database checks
# membership in these roles against the live catalog as well.
PRIVILEGED_DB_ROLES = (
    "central_iam_owner",
    "central_iam_migrator",
    "central_iam_tenant_resolver",
    "central_iam_audit_writer",
    "central_iam_partition_manager",
)
FORBIDDEN_DB_USERS = frozenset({"postgres", *PRIVILEGED_DB_ROLES})

PostgresSslMode = Literal["disable", "allow", "prefer", "require", "verify-ca", "verify-full"]

MIN_HMAC_KEY_BYTES = 32


def parse_hmac_keyring(raw: str) -> dict[int, bytes]:
    """Parse ``"<version>:<base64url key>,..."`` into ``{version: key}``.

    Raises:
        ValueError: On a malformed entry, duplicate version or short key. The
            message never contains key material.
    """
    import base64  # noqa: PLC0415 - only needed when keys are configured
    import binascii  # noqa: PLC0415

    keys: dict[int, bytes] = {}
    for position, entry in enumerate((e.strip() for e in raw.split(",") if e.strip()), 1):
        version_text, sep, encoded = entry.partition(":")
        if not sep or not version_text.isdigit() or int(version_text) < 1:
            raise ValueError(f"entry {position} must be '<version>:<base64url key>'")
        version = int(version_text)
        if version in keys:
            raise ValueError(f"version {version} appears more than once")
        try:
            key = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        except (binascii.Error, ValueError):
            raise ValueError(f"version {version} is not valid base64url") from None
        if len(key) < MIN_HMAC_KEY_BYTES:
            raise ValueError(f"version {version} must be at least {MIN_HMAC_KEY_BYTES} bytes")
        keys[version] = key
    if not keys:
        raise ValueError("no keys configured")
    return keys


class Environment(StrEnum):
    """Deployment environment."""

    LOCAL = "local"
    INTEGRATION = "integration"
    QA = "qa"
    STAGING = "staging"
    PRODUCTION = "production"


class Settings(BaseSettings):
    """Service configuration. Secrets are ``SecretStr`` and never logged."""

    model_config = SettingsConfigDict(env_file=None, extra="ignore", frozen=True)

    # Required, with no default: a missing ENVIRONMENT must never silently
    # select local (relaxed) behaviour in a deployed environment.
    environment: Environment
    log_level: str = "INFO"
    enable_api_docs: bool = False

    postgres_host: str
    postgres_port: Annotated[int, Field(ge=1, le=65535)] = 5432
    postgres_db: str = "central_iam"
    postgres_user: str = "central_iam_runtime"
    postgres_password: SecretStr
    # verify-full outside local (enforced below): encrypts and authenticates the server.
    postgres_sslmode: PostgresSslMode = "verify-full"
    db_pool_min_size: Annotated[int, Field(ge=1)] = 1
    db_pool_max_size: Annotated[int, Field(ge=1)] = 10
    db_connect_timeout_seconds: Annotated[float, Field(gt=0)] = 5.0

    redis_url: SecretStr
    redis_timeout_seconds: Annotated[float, Field(gt=0)] = 2.0

    # Exact issuer identifier (ADR-032), e.g. https://iam.example.com/iam. No
    # trailing slash; it must never change once clients are configured.
    iam_issuer: str

    # Requests per minute (ADR-040). Per source IP, and per client where listed.
    rate_limit_authorize_per_ip: Annotated[int, Field(ge=1, le=1_000_000)] = 60
    rate_limit_authorize_per_client: Annotated[int, Field(ge=1, le=1_000_000)] = 1200
    rate_limit_callback_per_ip: Annotated[int, Field(ge=1, le=1_000_000)] = 60
    rate_limit_admin_per_ip: Annotated[int, Field(ge=1, le=1_000_000)] = 600
    rate_limit_admin_per_client: Annotated[int, Field(ge=1, le=1_000_000)] = 3000

    # Largest request body accepted (Blueprint §15.1). Larger bodies get 413.
    max_request_body_bytes: Annotated[int, Field(ge=1024, le=10 * 1024 * 1024)] = 1024 * 1024

    # Comma-separated IPs/CIDRs of the reverse proxies (ingress) whose
    # X-Forwarded-For/Proto headers are trusted, so audit records the real
    # client IP. Required outside local; '*' is never accepted.
    trusted_proxies: str | None = None

    # Comma-separated client_ids allowed to call the admin API (the admin
    # console). Required outside local. Locally defaults to the dev signer's client.
    admin_client_ids: str | None = None

    # HMAC keys for client-secret digests (ADR-025, DDD §9): "<version>:<base64url key>"
    # pairs, comma-separated, each key >= 32 bytes. The highest version signs new
    # secrets; older versions still verify existing ones during key rotation.
    # Injected from Azure Key Vault (e.g. the AKS Secrets Store CSI driver, ADR-039).
    # Optional: without it, client secrets cannot be issued
    # (private_key_jwt still works).
    client_secret_hmac_keys: SecretStr | None = None

    # The platform's multi-tenant Entra application (ADR-018), used for identity
    # providers with app_ownership=PLATFORM_APP. Customer apps carry their own ID.
    entra_platform_client_id: UUID | None = None

    # Azure Key Vault (ADR-039). KEY_VAULT_NAMES is the comma-separated allowlist of
    # vaults that akv:/akv-key: references may name; unset disables Key Vault (env:
    # references still work locally). Credentials are never configured here: on AKS
    # the Azure SDK uses Workload Identity; locally, `az login` against a dev vault.
    key_vault_names: str | None = None
    key_vault_dns_suffix: str = "vault.azure.net"  # vault.azure.cn, vault.usgovcloudapi.net, ...
    key_vault_timeout_seconds: Annotated[float, Field(gt=0, le=30)] = 5.0
    secret_cache_seconds: Annotated[int, Field(ge=0, le=300)] = 300  # ADR-036: at most 5 min

    @field_validator("key_vault_names", mode="before")
    @classmethod
    def _vault_names(cls, value: object) -> object:
        if value is None or value == "":
            return None
        names = [name.strip().lower() for name in str(value).split(",") if name.strip()]
        for name in names:
            if not re.fullmatch(r"[a-z][a-z0-9-]{1,22}[a-z0-9]", name):
                raise ValueError("KEY_VAULT_NAMES must list Azure Key Vault names (3-24 chars)")
        return ",".join(names) or None

    @field_validator("key_vault_dns_suffix")
    @classmethod
    def _dns_suffix(cls, value: str) -> str:
        if not re.fullmatch(r"vault\.[a-z0-9.-]+", value):
            raise ValueError("KEY_VAULT_DNS_SUFFIX must look like vault.azure.net")
        return value

    @field_validator("client_secret_hmac_keys", mode="before")
    @classmethod
    def _empty_hmac_keys_means_unset(cls, value: object) -> object:
        # docker-compose passes "" for an unset variable.
        return None if value == "" else value

    @field_validator("client_secret_hmac_keys")
    @classmethod
    def _validate_hmac_keys(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            parse_hmac_keyring(value.get_secret_value())  # raises without echoing the keys
        return value

    @field_validator("trusted_proxies", "admin_client_ids")
    @classmethod
    def _normalise_csv(cls, value: str | None) -> str | None:
        if value is None:
            return None
        items = [item.strip() for item in value.split(",") if item.strip()]
        return ",".join(items) or None

    @field_validator("trusted_proxies")
    @classmethod
    def _no_wildcard_proxies(cls, value: str | None) -> str | None:
        if value is not None and "*" in value:
            raise ValueError("TRUSTED_PROXIES must list specific IPs or CIDRs, never '*'")
        return value

    @field_validator("iam_issuer")
    @classmethod
    def _validate_issuer(cls, value: str) -> str:
        if value.endswith("/") or "?" in value or "#" in value:
            raise ValueError("IAM_ISSUER must have no trailing slash, query or fragment")
        if not value.startswith(("https://", "http://localhost", "http://127.0.0.1")):
            raise ValueError("IAM_ISSUER must be an https URL")
        return value

    @field_validator("postgres_user")
    @classmethod
    def _reject_privileged_db_user(cls, value: str) -> str:
        if value in FORBIDDEN_DB_USERS:
            raise ValueError(
                f"POSTGRES_USER={value!r} is a privileged account; "
                "the API must connect as the least-privilege runtime role"
            )
        return value

    @field_validator("log_level")
    @classmethod
    def _normalise_log_level(cls, value: str) -> str:
        level = value.upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError(f"unsupported log level {value!r}")
        return level

    @model_validator(mode="after")
    def _require_tls_outside_local(self) -> Self:
        # SDD §15.1: TLS for internal sensitive traffic. Only a developer
        # machine may talk to PostgreSQL/Redis in plaintext.
        if self.environment is Environment.LOCAL:
            return self
        if self.postgres_sslmode != "verify-full":
            raise ValueError(
                f"POSTGRES_SSLMODE must be 'verify-full' in {self.environment.value}, "
                f"got {self.postgres_sslmode!r}"
            )
        if not self.redis_url.get_secret_value().startswith("rediss://"):
            raise ValueError(f"REDIS_URL must use TLS (rediss://) in {self.environment.value}")
        if not self.iam_issuer.startswith("https://"):
            raise ValueError(f"IAM_ISSUER must use https in {self.environment.value}")
        if self.trusted_proxies is None:
            raise ValueError(f"TRUSTED_PROXIES must be set in {self.environment.value}")
        if self.admin_client_ids is None:
            raise ValueError(f"ADMIN_CLIENT_IDS must be set in {self.environment.value}")
        return self

    @property
    def key_vault_name_set(self) -> frozenset[str]:
        """Vaults that references may name (empty: Key Vault disabled)."""
        return frozenset((self.key_vault_names or "").split(",")) - {""}

    @property
    def trusted_proxy_list(self) -> list[str]:
        """Proxies whose forwarding headers are trusted (local default: loopback)."""
        return (self.trusted_proxies or "127.0.0.1").split(",")

    @property
    def admin_client_id_set(self) -> frozenset[str]:
        """Clients allowed to call the admin API (local default: the dev signer's client)."""
        return frozenset((self.admin_client_ids or "dev-admin-console").split(","))

    @property
    def admin_api_audience(self) -> str:
        """Audience of access tokens for the admin API (ADR-029)."""
        return f"{self.iam_issuer}/api"

    @property
    def trust_dev_signing_keys(self) -> bool:
        """Dev-signer keys (``key_reference`` starting ``dev-local:``) are trusted only locally."""
        return self.is_local

    @property
    def is_local(self) -> bool:
        """Whether this is a developer machine."""
        return self.environment is Environment.LOCAL

    @property
    def api_docs_enabled(self) -> bool:
        """Interactive docs are only ever served in local development."""
        return self.enable_api_docs and self.is_local

    def postgres_conninfo(self) -> str:
        """Return a libpq connection string. Contains the password: never log it."""
        return build_conninfo(
            host=self.postgres_host,
            port=self.postgres_port,
            dbname=self.postgres_db,
            user=self.postgres_user,
            password=self.postgres_password.get_secret_value(),
            sslmode=self.postgres_sslmode,
            connect_timeout=max(1, round(self.db_connect_timeout_seconds)),
            application_name="central-iam-api",
        )


def build_conninfo(**parts: str | int) -> str:
    """Build a libpq connection string with every value quoted."""
    return " ".join(f"{key}={_quote_conninfo(str(value))}" for key, value in parts.items())


def _quote_conninfo(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


class ConfigurationError(RuntimeError):
    """Settings are missing or invalid. The message never contains input values."""


def describe_validation_error(exc: ValidationError) -> str:
    """Summarise a settings error by field and reason only.

    Pydantic's default message echoes the raw input, which would print secrets
    such as POSTGRES_PASSWORD into logs.
    """
    problems = [
        f"{'.'.join(str(part) for part in err['loc']) or 'settings'}: {err['msg']}"
        for err in exc.errors(include_input=False, include_url=False, include_context=False)
    ]
    return "invalid configuration: " + "; ".join(problems)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load settings once from the process environment.

    Raises:
        ConfigurationError: If settings are missing or invalid (no values echoed).
    """
    try:
        return Settings()
    except ValidationError as exc:
        # `from None` drops the original exception, whose text contains the input.
        raise ConfigurationError(describe_validation_error(exc)) from None
