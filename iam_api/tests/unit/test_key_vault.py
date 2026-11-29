"""Key Vault secret store and resolver (Sprint 2 step 1, ADR-036, ADR-039). No Azure needed."""

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from azure.core.exceptions import (
    ClientAuthenticationError,
    HttpResponseError,
    ResourceNotFoundError,
    ServiceRequestError,
)
from azure.identity.aio import DefaultAzureCredential, ManagedIdentityCredential
from pydantic import SecretStr

from app.core.config import Environment
from app.core.key_vault import (
    KeyVaultSecretStore,
    SecretAccessDeniedError,
    SecretNotFoundError,
    SecretStoreUnavailableError,
    StoredSecret,
    build_credential,
)
from app.core.secret_resolver import SecretResolver
from app.core.secrets import SecretReferenceError
from tests.conftest import make_settings

EXPIRY = datetime(2027, 3, 1, tzinfo=UTC)
SECRET_VALUE = "Xq8Q~live-secret-value-1234567890"


class FakeStore:
    def __init__(self) -> None:
        self.calls = 0
        self.value = SECRET_VALUE
        self.delay = 0.0

    async def get_secret(self, vault_name: str, secret_name: str) -> StoredSecret:
        self.calls += 1
        await asyncio.sleep(self.delay)
        if secret_name == "missing":
            raise SecretNotFoundError("the secret was not found")
        return StoredSecret(
            value=SecretStr(self.value), expires_at=EXPIRY, version=f"v{self.calls}"
        )

    async def close(self) -> None:
        return None


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


REF = "akv:kv-ciam-dev/tenant-acme-entra"


async def test_resolves_and_caches_for_at_most_the_cache_time() -> None:
    store, clock = FakeStore(), Clock()
    resolver = SecretResolver(store, allow_env=False, cache_seconds=300, clock=clock)
    first = await resolver.resolve(REF)
    assert first.value.get_secret_value() == SECRET_VALUE
    assert first.expires_at == EXPIRY and first.version == "v1"
    clock.now += 299
    assert (await resolver.resolve(REF)).version == "v1" and store.calls == 1
    clock.now += 1
    assert (await resolver.resolve(REF)).version == "v2" and store.calls == 2


async def test_invalidate_forces_one_re_read_after_invalid_client() -> None:
    store = FakeStore()
    resolver = SecretResolver(store, allow_env=False, cache_seconds=300)
    await resolver.resolve(REF)
    store.value = "rotated-secret"
    assert (await resolver.resolve(REF)).value.get_secret_value() == SECRET_VALUE  # still cached
    resolver.invalidate(REF)
    assert (await resolver.resolve(REF)).value.get_secret_value() == "rotated-secret"


async def test_concurrent_resolves_share_one_fetch() -> None:
    store = FakeStore()
    store.delay = 0.05
    resolver = SecretResolver(store, allow_env=False, cache_seconds=300)
    results = await asyncio.gather(*(resolver.resolve(REF) for _ in range(10)))
    assert store.calls == 1 and {r.version for r in results} == {"v1"}


async def test_env_references_are_local_only() -> None:
    local = SecretResolver(
        None, allow_env=True, cache_seconds=300, environ={"ACME_SECRET": "local-value"}
    )
    resolved = await local.resolve("env:ACME_SECRET")
    assert resolved.value.get_secret_value() == "local-value" and resolved.expires_at is None
    with pytest.raises(SecretNotFoundError):
        await local.resolve("env:NOT_SET_VAR")
    deployed = SecretResolver(
        None, allow_env=False, cache_seconds=300, environ={"ACME_SECRET": "x"}
    )
    with pytest.raises(SecretReferenceError):
        await deployed.resolve("env:ACME_SECRET")


async def test_akv_without_key_vault_configured() -> None:
    resolver = SecretResolver(None, allow_env=True, cache_seconds=300)
    with pytest.raises(SecretStoreUnavailableError, match="KEY_VAULT_NAMES"):
        await resolver.resolve(REF)


async def test_errors_are_not_cached_and_never_echo_values() -> None:
    store = FakeStore()
    resolver = SecretResolver(store, allow_env=False, cache_seconds=300)
    for _ in range(2):
        with pytest.raises(SecretNotFoundError) as caught:
            await resolver.resolve("akv:kv-ciam-dev/missing")
        assert SECRET_VALUE not in str(caught.value)
    assert store.calls == 2


def test_secret_values_are_masked() -> None:
    assert SECRET_VALUE not in repr(StoredSecret(SecretStr(SECRET_VALUE), None, None))


# ---------------------------------------------------------------- the Azure SDK store


def store_with(client: Any) -> KeyVaultSecretStore:
    settings = make_settings(key_vault_names="kv-ciam-dev")
    store = KeyVaultSecretStore(settings, credential=SimpleNamespace())
    store._clients["kv-ciam-dev"] = client
    return store


class FakeClient:
    def __init__(self, outcome: Any) -> None:
        self.outcome = outcome

    async def get_secret(self, name: str) -> Any:
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def kv_secret(value: str | None, *, enabled: bool = True) -> Any:
    return SimpleNamespace(
        value=value,
        properties=SimpleNamespace(enabled=enabled, expires_on=EXPIRY, version="abc123"),
    )


async def test_store_returns_value_expiry_and_version() -> None:
    stored = await store_with(FakeClient(kv_secret(SECRET_VALUE))).get_secret(
        "kv-ciam-dev", "tenant-acme-entra"
    )
    assert stored.value.get_secret_value() == SECRET_VALUE
    assert (stored.expires_at, stored.version) == (EXPIRY, "abc123")


def http_error(status: int) -> HttpResponseError:
    error = HttpResponseError(message="denied")
    error.status_code = status
    return error


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        (ResourceNotFoundError("nope"), SecretNotFoundError),
        (kv_secret(SECRET_VALUE, enabled=False), SecretNotFoundError),
        (kv_secret(None), SecretNotFoundError),
        (http_error(403), SecretAccessDeniedError),
        (http_error(500), SecretStoreUnavailableError),
        (ClientAuthenticationError("no identity"), SecretStoreUnavailableError),
        (ServiceRequestError("dns"), SecretStoreUnavailableError),
    ],
)
async def test_store_error_mapping(outcome: Any, expected: type[Exception]) -> None:
    with pytest.raises(expected) as caught:
        await store_with(FakeClient(outcome)).get_secret("kv-ciam-dev", "tenant-acme-entra")
    assert SECRET_VALUE not in str(caught.value)


async def test_store_refuses_vaults_outside_the_allowlist() -> None:
    with pytest.raises(SecretAccessDeniedError, match="KEY_VAULT_NAMES"):
        await store_with(FakeClient(kv_secret("x"))).get_secret("kv-someone-else", "s")


async def test_credentials_per_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    local = build_credential(make_settings())
    assert isinstance(local, DefaultAzureCredential)
    await local.close()
    monkeypatch.delenv("AZURE_FEDERATED_TOKEN_FILE", raising=False)
    deployed = build_credential(
        make_settings(
            environment=Environment.PRODUCTION,
            postgres_sslmode="verify-full",
            redis_url=SecretStr("rediss://redis:6380/0"),
            iam_issuer="https://iam.example.com/iam",
            trusted_proxies="10.0.0.0/8",
            admin_client_ids="admin-console",
        )
    )
    assert isinstance(deployed, ManagedIdentityCredential)  # never developer or env credentials
    await deployed.close()


@pytest.mark.parametrize("names", ["a", "kv_with_underscore", "x" * 25, "9starts-with-digit"])
def test_key_vault_names_setting_is_validated(names: str) -> None:
    with pytest.raises(ValueError, match="KEY_VAULT_NAMES"):
        make_settings(key_vault_names=names)


def test_key_vault_names_are_case_insensitive() -> None:
    assert make_settings(key_vault_names="KV-Upper").key_vault_name_set == {"kv-upper"}


def test_key_vault_name_set() -> None:
    assert make_settings(key_vault_names="kv-a1, KV-B2").key_vault_name_set == {"kv-a1", "kv-b2"}
    assert make_settings(key_vault_names="").key_vault_name_set == frozenset()


async def test_check_secret_tool_never_prints_the_value(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from app.ops import check_secret  # noqa: PLC0415

    monkeypatch.setattr(check_secret, "get_settings", make_settings)
    monkeypatch.setenv("CHECK_TOOL_SECRET", SECRET_VALUE)
    assert await check_secret.check("env:CHECK_TOOL_SECRET") == 0
    assert await check_secret.check("env:NOT_SET_ANYWHERE") == 1
    assert await check_secret.check("akv:kv-ciam-dev/x") == 1  # Key Vault not configured here
    out = capsys.readouterr()
    assert "OK: env:CHECK_TOOL_SECRET resolved" in out.out and "no expiry set" in out.out
    assert SECRET_VALUE not in out.out + out.err
