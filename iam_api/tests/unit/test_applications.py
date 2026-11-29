import base64
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from pydantic import SecretStr, ValidationError

from app.core.config import ConfigurationError, describe_validation_error, parse_hmac_keyring
from app.core.errors import ApiError
from app.domains.applications.jwk import JwkError, thumbprint, validate_public_jwk
from app.domains.applications.models import (
    ApplicationCreate,
    ApplicationType,
    ApplicationUpdate,
    ClientAuthMethod,
    validate_backchannel_uri,
    validate_redirect_uri,
)
from app.security.client_secrets import ClientSecretKeyring, SecretDigest
from tests.conftest import make_settings


def b64(value: int, length: int | None = None) -> str:
    raw = value.to_bytes(length or (value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def rsa_jwk(bits: int = 2048, **extra: Any) -> dict[str, Any]:
    numbers = rsa.generate_private_key(65537, bits).public_key().public_numbers()
    return {"kty": "RSA", "n": b64(numbers.n), "e": b64(numbers.e), **extra}


def ec_jwk(**extra: Any) -> dict[str, Any]:
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": b64(numbers.x, 32), "y": b64(numbers.y, 32), **extra}


# ---------------------------------------------------------------- JWK


def test_rsa_key_is_accepted_and_kid_defaults_to_thumbprint() -> None:
    key = validate_public_jwk(rsa_jwk())
    assert key.kid == key.thumbprint == thumbprint(key.jwk)
    assert key.jwk["use"] == "sig"
    assert set(key.jwk) == {"kty", "n", "e", "kid", "use"}


def test_ec_key_with_explicit_kid_and_alg() -> None:
    key = validate_public_jwk(ec_jwk(kid="key-2026", alg="ES256", use="sig"))
    assert key.kid == "key-2026"
    assert key.jwk["alg"] == "ES256"


def test_thumbprint_ignores_optional_members() -> None:
    jwk = rsa_jwk()
    assert validate_public_jwk({**jwk, "kid": "a"}).thumbprint == validate_public_jwk(jwk).kid


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"d": "AQAB"}, "private"),
        ({"kty": "oct", "k": "c2VjcmV0"}, "private"),
        ({"kty": "OKP"}, "kty"),
        ({"x5c": ["MII..."]}, "unsupported"),
        ({"use": "enc"}, "use"),
        ({"alg": "HS256"}, "alg"),
        ({"alg": "ES256"}, "alg"),
        ({"e": b64(65536)}, "exponent"),
        ({"n": "not base64!"}, "base64url"),
        ({"kid": "has space"}, "kid"),
    ],
)
def test_bad_rsa_jwks_are_rejected(change: dict[str, Any], message: str) -> None:
    with pytest.raises(JwkError, match=message):
        validate_public_jwk({**rsa_jwk(), **change})


def test_weak_rsa_key_is_rejected() -> None:
    with pytest.raises(JwkError, match="2048"):
        validate_public_jwk(rsa_jwk(bits=1024))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"crv": "secp256k1"}, "crv"),
        ({"x": b64(1, 31)}, "32 bytes"),
        ({"y": b64(5, 32)}, "curve"),
        ({"alg": "ES384"}, "ES256"),
    ],
)
def test_bad_ec_jwks_are_rejected(change: dict[str, Any], message: str) -> None:
    with pytest.raises(JwkError, match=message):
        validate_public_jwk({**ec_jwk(), **change})


def test_jwk_errors_never_contain_key_material() -> None:
    jwk = rsa_jwk(d="c2VjcmV0LXByaXZhdGU")
    with pytest.raises(JwkError) as caught:
        validate_public_jwk(jwk)
    assert jwk["n"] not in str(caught.value)
    assert "c2VjcmV0" not in str(caught.value)


# ---------------------------------------------------------------- redirect URIs

WEB, NATIVE, SERVICE = ApplicationType.WEB, ApplicationType.NATIVE, ApplicationType.SERVICE


@pytest.mark.parametrize(
    ("uri", "app_type"),
    [
        ("https://app.example.com/callback", WEB),
        ("https://localhost:3443/auth/callback", WEB),
        ("https://app.example.com/cb?x=1", WEB),
        ("https://app.example.com/callback", NATIVE),
        ("http://127.0.0.1/callback", NATIVE),
        ("http://127.0.0.1:51234/callback", NATIVE),
        ("http://[::1]:8080/cb", NATIVE),
        ("com.example.app:/oauth2redirect", NATIVE),
    ],
)
def test_valid_redirect_uris(uri: str, app_type: ApplicationType) -> None:
    assert validate_redirect_uri(uri, app_type) == uri


@pytest.mark.parametrize(
    ("uri", "app_type", "message"),
    [
        ("http://app.example.com/cb", WEB, "https"),
        ("http://127.0.0.1/cb", WEB, "https"),
        ("https://app.example.com/cb#frag", WEB, "fragments"),
        ("https://*.example.com/cb", WEB, "wildcards"),
        ("https://app.example.com/c b", WEB, "whitespace"),
        ("https://user@app.example.com/cb", WEB, "https"),
        ("https:///no-host", WEB, "https"),
        ("http://localhost:8080/cb", NATIVE, "127.0.0.1"),
        ("http://10.0.0.1/cb", NATIVE, "127.0.0.1"),
        ("myapp:/cb", NATIVE, "reverse-domain"),
        ("com.example.app://cb", NATIVE, None),
        ("https://app.example.com/cb", SERVICE, "SERVICE"),
        ("https://app.example.com/" + "a" * 2048, WEB, "2048"),
        # Accepted by urlsplit but not by the DDL patterns (found in review):
        ("HTTPS://app.example.com/cb", WEB, "https://"),
        ("HTTP://127.0.0.1/cb", NATIVE, "127.0.0.1"),
        ("http://127.0.0.1?x=1", NATIVE, "127.0.0.1"),
        ("http://127.0.0.1:123456/cb", NATIVE, "127.0.0.1"),
        ("http://127.0.0.1:0/cb", NATIVE, "127.0.0.1"),
        ("Com.Example.App:/cb", NATIVE, "reverse-domain"),
    ],
)
def test_invalid_redirect_uris(uri: str, app_type: ApplicationType, message: str | None) -> None:
    if message is None:  # "://" after a private scheme is accepted by the DB rule too
        assert validate_redirect_uri(uri, app_type) == uri
        return
    with pytest.raises(ValueError, match=message):
        validate_redirect_uri(uri, app_type)


def test_backchannel_uri() -> None:
    assert validate_backchannel_uri("https://app.example.com/bcl") == "https://app.example.com/bcl"
    for uri in (
        "http://app.example.com/bcl",
        "HTTPS://app.example.com/bcl",
        "https://u@a.example.com/b",
    ):
        with pytest.raises(ValueError, match="https://"):
            validate_backchannel_uri(uri)


def test_python_rules_never_accept_what_the_database_rejects() -> None:
    """Every URI the Python rules accept must also pass the DDL patterns (004, 009)."""
    import re  # noqa: PLC0415

    web_db = re.compile(r"^https://[^/?]+")
    native_db = re.compile(
        r"^https://[^/?]+|^http://(127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?(/|$)"
        r"|^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+:/"
    )
    candidates = [
        f"{scheme}{host}{port}{path}"
        for scheme in ("https://", "HTTPS://", "http://", "HTTP://", "com.example.app:/", "x:/")
        for host in ("app.example.com", "127.0.0.1", "[::1]", "localhost", "")
        for port in ("", ":8080", ":99999")
        for path in ("", "/", "/cb", "?q=1", "/cb?q=1")
    ]
    for uri in candidates:
        for app_type, pattern in ((WEB, web_db), (NATIVE, native_db)):
            try:
                validate_redirect_uri(uri, app_type)
            except ValueError:
                continue
            assert pattern.match(uri), f"{app_type}: {uri} accepted but the database rejects it"


# ---------------------------------------------------------------- application models


def web(**extra: Any) -> dict[str, Any]:
    return {"name": "App", "owner_reference": "team-a", "application_type": "WEB", **extra}


def test_web_defaults() -> None:
    app = ApplicationCreate.model_validate(web(redirect_uris=["https://a.example.com/cb"]))
    assert app.client_auth_method is ClientAuthMethod.PRIVATE_KEY_JWT
    assert app.grant_types == ["authorization_code", "refresh_token"]


def test_native_defaults_to_public_client_and_no_refresh_opt_out() -> None:
    app = ApplicationCreate.model_validate(
        web(application_type="NATIVE", allow_refresh_tokens=False)
    )
    assert app.client_auth_method is ClientAuthMethod.NONE
    assert app.grant_types == ["authorization_code"]


def test_service_grants_and_binding() -> None:
    app = ApplicationCreate.model_validate(
        web(application_type="SERVICE", service_tenant_id="7d2c5a1e-4b8f-4f5e-9a3c-1f0e6d7b8a90")
    )
    assert app.grant_types == ["client_credentials"]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (web(client_auth_method="NONE"), "WEB applications must use"),
        (web(application_type="NATIVE", client_auth_method="CLIENT_SECRET_BASIC"), "NATIVE"),
        (web(application_type="SERVICE", client_auth_method="CLIENT_SECRET_BASIC"), "SERVICE"),
        (web(application_type="SERVICE"), "service_tenant_id"),
        (web(service_tenant_id="7d2c5a1e-4b8f-4f5e-9a3c-1f0e6d7b8a90"), "only for SERVICE"),
        (
            web(
                application_type="SERVICE",
                service_tenant_id="7d2c5a1e-4b8f-4f5e-9a3c-1f0e6d7b8a90",
                allow_refresh_tokens=True,
            ),
            "refresh",
        ),
        (
            web(
                application_type="SERVICE",
                service_tenant_id="7d2c5a1e-4b8f-4f5e-9a3c-1f0e6d7b8a90",
                redirect_uris=["https://a.example.com/cb"],
            ),
            "redirect",
        ),
        (web(application_type="NATIVE", backchannel_logout_uri="https://a.example.com/b"), "WEB"),
        (web(redirect_uris=["https://a.example.com/cb", "https://a.example.com/cb"]), "duplicates"),
        (web(post_logout_redirect_uris=["http://a.example.com/out"]), "post_logout"),
        (web(redirect_uris=[f"https://a.example.com/{i}" for i in range(21)]), "20"),
        (web(client_id="chosen-by-me"), "Extra inputs"),
    ],
)
def test_invalid_registrations(body: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        ApplicationCreate.model_validate(body)


def test_update_requires_a_change_and_rejects_null_name() -> None:
    with pytest.raises(ValidationError, match="at least one"):
        ApplicationUpdate.model_validate({})
    with pytest.raises(ValidationError, match="name cannot be null"):
        ApplicationUpdate.model_validate({"name": None})
    clear = ApplicationUpdate.model_validate({"backchannel_logout_uri": None})
    assert "backchannel_logout_uri" in clear.model_fields_set


# ---------------------------------------------------------------- client secrets

KEY_1 = base64.urlsafe_b64encode(b"k" * 32).rstrip(b"=").decode()
KEY_2 = base64.urlsafe_b64encode(b"z" * 48).rstrip(b"=").decode()


def test_keyring_parsing() -> None:
    assert parse_hmac_keyring(f"1:{KEY_1}, 2:{KEY_2}") == {1: b"k" * 32, 2: b"z" * 48}


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ("", "no keys"),
        (KEY_1, "entry 1"),
        (f"0:{KEY_1}", "entry 1"),
        (f"1:{KEY_1},1:{KEY_2}", "more than once"),
        ("1:" + base64.urlsafe_b64encode(b"short").decode(), "32 bytes"),
        ("1:not*base64", "base64url"),
    ],
)
def test_bad_keyrings(raw: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_hmac_keyring(raw)


def test_bad_keyring_in_settings_does_not_echo_the_key() -> None:
    secretish = "1:" + base64.urlsafe_b64encode(b"tooshort-secret").decode()
    with pytest.raises(ValidationError) as caught:
        make_settings(client_secret_hmac_keys=SecretStr(secretish))
    message = describe_validation_error(caught.value)
    assert "client_secret_hmac_keys" in message
    assert "tooshort" not in message and secretish not in message
    assert issubclass(ConfigurationError, RuntimeError)


def test_secret_generation_digest_and_rotation() -> None:
    old = ClientSecretKeyring({1: b"k" * 32})
    secret, digest = old.generate()
    assert len(secret) >= 43 and digest.key_version == 1 and len(digest.digest) == 32
    assert old.verify(secret, digest)
    assert not old.verify(secret + "x", digest)
    rotated = ClientSecretKeyring({1: b"k" * 32, 2: b"z" * 48})
    assert rotated.active_version == 2
    assert rotated.verify(secret, digest)  # old secrets still verify after rotation
    assert rotated.generate()[1].key_version == 2
    assert not old.verify(secret, SecretDigest(digest.digest, 9))  # unknown version fails closed
    assert old.generate()[0] != secret


def test_keyring_from_settings() -> None:
    with pytest.raises(ApiError) as caught:
        ClientSecretKeyring.from_settings(make_settings())
    assert caught.value.status == 503
    keyring = ClientSecretKeyring.from_settings(
        make_settings(client_secret_hmac_keys=SecretStr(f"1:{KEY_1},2:{KEY_2}"))
    )
    assert keyring.active_version == 2
    with pytest.raises(ValueError, match="at least one"):
        ClientSecretKeyring({})


def test_empty_hmac_keys_mean_not_configured() -> None:
    assert make_settings(client_secret_hmac_keys="").client_secret_hmac_keys is None
