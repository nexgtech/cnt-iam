"""Secret references: never a value, env: only locally (ADR-036)."""

import pytest

from app.core.secrets import SecretReference, SecretReferenceError


def test_key_vault_reference() -> None:
    ref = SecretReference.parse("akv:kv-ciam-dev/tenant-acme-entra", allow_env=False)
    assert (ref.scheme, ref.location) == ("akv", "kv-ciam-dev/tenant-acme-entra")
    assert (ref.vault_name, ref.secret_name) == ("kv-ciam-dev", "tenant-acme-entra")
    assert str(ref) == "akv:kv-ciam-dev/tenant-acme-entra"
    env = SecretReference.parse("env:ACME_SECRET", allow_env=True)
    assert env.vault_name is None and env.secret_name is None


def test_env_reference_only_when_allowed() -> None:
    assert SecretReference.parse("env:ACME_SECRET", allow_env=True).scheme == "env"
    with pytest.raises(SecretReferenceError, match="local development"):
        SecretReference.parse("env:ACME_SECRET", allow_env=False)


@pytest.mark.parametrize(
    "value",
    [
        "Xq8Q~abcDEF.ghiJKL-mno_pqrSTUvwx12345",
        "vault:kv/central-iam/tenants/acme/entra",  # HashiCorp Vault form, replaced (ADR-039)
        "akv: kv-ciam-dev/with-space",
        "akv:KV-Upper/secret",
        "akv:kv-ciam-dev/x#field",
        "akv:kv/too-short-vault",
        "akv:kv-ciam-dev/a/b",
        "akv:kv-ciam-dev/-leading-dash",
        "env:lower",
        "https://kv-ciam-dev.vault.azure.net/secrets/x",
        "kv/central-iam/x",
    ],
)
def test_invalid_references_do_not_echo_the_value(value: str) -> None:
    with pytest.raises(SecretReferenceError) as caught:
        SecretReference.parse(value, allow_env=True)
    assert value not in str(caught.value)
