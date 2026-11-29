"""Secret references: never a value, env: only locally (ADR-036)."""

import pytest

from app.core.secrets import SecretReference, SecretReferenceError


def test_vault_reference() -> None:
    ref = SecretReference.parse("vault:kv/central-iam/tenants/acme/entra", allow_env=False)
    assert (ref.scheme, ref.location) == ("vault", "kv/central-iam/tenants/acme/entra")
    assert str(ref) == "vault:kv/central-iam/tenants/acme/entra"


def test_env_reference_only_when_allowed() -> None:
    assert SecretReference.parse("env:ACME_SECRET", allow_env=True).scheme == "env"
    with pytest.raises(SecretReferenceError, match="local development"):
        SecretReference.parse("env:ACME_SECRET", allow_env=False)


@pytest.mark.parametrize(
    "value",
    [
        "Xq8Q~abcDEF.ghiJKL-mno_pqrSTUvwx12345",
        "vault: kv/with-space",
        "vault:KV/Upper",
        "vault:kv/x#field",
        "env:lower",
        "https://vault.example.com/v1/kv/x",
        "kv/central-iam/x",
    ],
)
def test_invalid_references_do_not_echo_the_value(value: str) -> None:
    with pytest.raises(SecretReferenceError) as caught:
        SecretReference.parse(value, allow_env=True)
    assert value not in str(caught.value)
