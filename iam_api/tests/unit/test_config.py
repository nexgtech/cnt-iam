"""Configuration safety rules."""

import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import (
    FORBIDDEN_DB_USERS,
    ConfigurationError,
    Environment,
    Settings,
    get_settings,
)
from tests.conftest import make_settings


@pytest.mark.parametrize("user", sorted(FORBIDDEN_DB_USERS))
def test_privileged_database_users_are_rejected(user: str) -> None:
    with pytest.raises(ValidationError, match="least-privilege runtime role"):
        make_settings(postgres_user=user)


def test_runtime_user_is_the_default() -> None:
    assert make_settings().postgres_user == "central_iam_runtime"


def test_secrets_are_not_exposed_in_repr() -> None:
    settings = make_settings(postgres_password=SecretStr("s3cr3t-value"))
    assert "s3cr3t-value" not in repr(settings)
    assert "s3cr3t-value" not in str(settings.model_dump())


def test_conninfo_quotes_values_and_carries_runtime_user() -> None:
    settings = make_settings(postgres_password=SecretStr("pa'ss\\word with space"))
    conninfo = settings.postgres_conninfo()
    assert "user='central_iam_runtime'" in conninfo
    assert r"password='pa\'ss\\word with space'" in conninfo
    assert "application_name='central-iam-api'" in conninfo


def test_docs_are_only_enabled_locally() -> None:
    assert make_settings(enable_api_docs=True).api_docs_enabled
    staging = make_settings(
        enable_api_docs=True,
        environment=Environment.STAGING,
        postgres_sslmode="verify-full",
        redis_url=SecretStr("rediss://cache:6380/0"),
        iam_issuer="https://iam.example.com/iam",
        trusted_proxies="10.0.0.0/8",
        admin_client_ids="admin-console",
    )
    assert not staging.api_docs_enabled
    assert not make_settings(enable_api_docs=False).api_docs_enabled


def test_log_level_is_normalised_and_validated() -> None:
    assert make_settings(log_level="debug").log_level == "DEBUG"
    with pytest.raises(ValidationError):
        make_settings(log_level="verbose")


def test_settings_load_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    get_settings.cache_clear()
    monkeypatch.setenv("ENVIRONMENT", "local")
    monkeypatch.setenv("POSTGRES_HOST", "db.internal")
    monkeypatch.setenv("IAM_ISSUER", "https://iam.example.com/iam")
    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8")
    monkeypatch.setenv("ADMIN_CLIENT_IDS", "admin-console")
    monkeypatch.setenv("POSTGRES_PASSWORD", "from-env")
    monkeypatch.setenv("REDIS_URL", "redis://cache:6379/0")
    try:
        loaded = get_settings()
        assert isinstance(loaded, Settings)
        assert loaded.postgres_host == "db.internal"
        assert loaded.postgres_password.get_secret_value() == "from-env"
    finally:
        get_settings.cache_clear()


def test_missing_required_settings_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("ENVIRONMENT", "POSTGRES_HOST", "POSTGRES_PASSWORD", "REDIS_URL"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ValidationError):
        Settings()


def test_environment_has_no_default(monkeypatch: pytest.MonkeyPatch) -> None:
    # A deployment that forgets ENVIRONMENT must fail, not fall back to local.
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.setenv("POSTGRES_HOST", "db.internal")
    monkeypatch.setenv("IAM_ISSUER", "https://iam.example.com/iam")
    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8")
    monkeypatch.setenv("ADMIN_CLIENT_IDS", "admin-console")
    monkeypatch.setenv("POSTGRES_PASSWORD", "x")
    monkeypatch.setenv("REDIS_URL", "rediss://cache:6380/0")
    with pytest.raises(ValidationError, match="environment"):
        Settings()


DEPLOYED_ENVIRONMENTS = [env for env in Environment if env is not Environment.LOCAL]


@pytest.mark.parametrize("environment", DEPLOYED_ENVIRONMENTS)
@pytest.mark.parametrize("sslmode", ["disable", "allow", "prefer", "require", "verify-ca"])
def test_deployed_environments_require_verified_postgres_tls(
    environment: Environment, sslmode: str
) -> None:
    with pytest.raises(ValidationError, match="verify-full"):
        make_settings(
            environment=environment,
            postgres_sslmode=sslmode,
            redis_url=SecretStr("rediss://cache:6380/0"),
        )


@pytest.mark.parametrize("environment", DEPLOYED_ENVIRONMENTS)
def test_deployed_environments_require_redis_tls(environment: Environment) -> None:
    with pytest.raises(ValidationError, match="rediss://"):
        make_settings(
            environment=environment,
            postgres_sslmode="verify-full",
            redis_url=SecretStr("redis://cache:6379/0"),
        )


def test_deployed_environment_with_tls_is_accepted() -> None:
    settings = make_settings(
        environment=Environment.PRODUCTION,
        postgres_sslmode="verify-full",
        redis_url=SecretStr("rediss://cache:6380/0"),
        iam_issuer="https://iam.example.com/iam",
        trusted_proxies="10.0.0.0/8",
        admin_client_ids="admin-console",
    )
    assert not settings.is_local
    assert "sslmode='verify-full'" in settings.postgres_conninfo()


def test_local_may_use_plaintext() -> None:
    settings = make_settings(postgres_sslmode="disable", redis_url=SecretStr("redis://r:6379/0"))
    assert settings.is_local


def test_default_sslmode_is_verify_full(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("POSTGRES_HOST", "db.internal")
    monkeypatch.setenv("IAM_ISSUER", "https://iam.example.com/iam")
    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8")
    monkeypatch.setenv("ADMIN_CLIENT_IDS", "admin-console")
    monkeypatch.setenv("POSTGRES_PASSWORD", "x")
    monkeypatch.setenv("REDIS_URL", "rediss://cache:6380/0")
    monkeypatch.delenv("POSTGRES_SSLMODE", raising=False)
    assert Settings().postgres_sslmode == "verify-full"


def test_unknown_sslmode_is_rejected() -> None:
    with pytest.raises(ValidationError):
        make_settings(postgres_sslmode="sometimes")


def test_configuration_errors_never_echo_input_values(monkeypatch: pytest.MonkeyPatch) -> None:
    get_settings.cache_clear()
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("POSTGRES_HOST", "db.internal")
    monkeypatch.setenv("IAM_ISSUER", "https://iam.example.com/iam")
    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8")
    monkeypatch.setenv("ADMIN_CLIENT_IDS", "admin-console")
    monkeypatch.setenv("POSTGRES_PASSWORD", "pw")  # short, so a default repr would show it
    monkeypatch.setenv("REDIS_URL", "redis://user:redis-secret@cache:6379/0")
    try:
        with pytest.raises(ConfigurationError) as caught:
            get_settings()
    finally:
        get_settings.cache_clear()
    message = str(caught.value)
    assert "rediss://" in message  # the reason is reported
    assert "redis-secret" not in message
    assert "'pw'" not in message
    assert "db.internal" not in message
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__


def test_missing_settings_are_reported_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    get_settings.cache_clear()
    for name in ("ENVIRONMENT", "POSTGRES_HOST", "REDIS_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("POSTGRES_PASSWORD", "hidden-value")
    try:
        with pytest.raises(ConfigurationError) as caught:
            get_settings()
    finally:
        get_settings.cache_clear()
    message = str(caught.value)
    assert "environment: Field required" in message
    assert "redis_url: Field required" in message
    assert "hidden-value" not in message


@pytest.mark.parametrize(
    "issuer",
    [
        "https://iam.example.com/iam/",
        "https://iam.example.com/iam?x=1",
        "https://iam.example.com/iam#f",
        "http://iam.example.com/iam",
        "ftp://iam.example.com/iam",
    ],
)
def test_invalid_issuers_are_rejected(issuer: str) -> None:
    with pytest.raises(ValidationError, match="IAM_ISSUER"):
        make_settings(iam_issuer=issuer)


def test_http_localhost_issuer_only_allowed_locally() -> None:
    assert make_settings(iam_issuer="http://localhost:8000/iam").is_local
    with pytest.raises(ValidationError, match="IAM_ISSUER must use https"):
        make_settings(
            environment=Environment.STAGING,
            postgres_sslmode="verify-full",
            redis_url=SecretStr("rediss://cache:6380/0"),
            iam_issuer="http://localhost:8000/iam",
        )


def test_admin_audience_and_dev_key_trust() -> None:
    local = make_settings(iam_issuer="http://localhost:8000/iam")
    assert local.admin_api_audience == "http://localhost:8000/iam/api"
    assert local.trust_dev_signing_keys
    deployed = make_settings(
        environment=Environment.PRODUCTION,
        postgres_sslmode="verify-full",
        redis_url=SecretStr("rediss://cache:6380/0"),
        iam_issuer="https://iam.example.com/iam",
        trusted_proxies="10.0.0.0/8",
        admin_client_ids="admin-console",
    )
    assert not deployed.trust_dev_signing_keys
