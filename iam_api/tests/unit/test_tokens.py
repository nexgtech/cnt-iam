"""Access-token validation: every rejection path in SDD §7.4 / ADR-024."""

import base64
import json
import time
import uuid
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from app.security.assurance import AssuranceLevel
from app.security.keys import load_public_jwk
from app.security.tokens import AccessTokenValidator, InvalidTokenError
from tests.tokens import ADMIN_AUDIENCE, ISSUER, SigningKey, admin_claims, mint, session_sid

SUBJECT = uuid.UUID("11111111-1111-4111-8111-111111111111")
TENANT = uuid.UUID("22222222-2222-4222-8222-222222222222")


class StaticKeys:
    """In-memory key resolver; counts refreshes."""

    def __init__(self, *keys: SigningKey) -> None:
        self.keys: dict[str, RSAPublicKey] = {k.kid: k.public_key for k in keys}
        self.pending: dict[str, RSAPublicKey] = {}
        self.refreshes = 0

    async def get(self, kid: str) -> RSAPublicKey | None:
        return self.keys.get(kid)

    async def refresh(self) -> None:
        self.refreshes += 1
        self.keys.update(self.pending)


@pytest.fixture(scope="module")
def key() -> SigningKey:
    return SigningKey.generate("k-1")


@pytest.fixture(scope="module")
def other_key() -> SigningKey:
    return SigningKey.generate("k-2")


def validator(keys: StaticKeys) -> AccessTokenValidator:
    return AccessTokenValidator(issuer=ISSUER, audience=ADMIN_AUDIENCE, keys=keys)


_SHAPING = {"scope", "assurance", "auth_age_seconds", "lifetime_seconds", "now"}


def claims(**overrides: Any) -> dict[str, Any]:
    shaping = {k: v for k, v in overrides.items() if k in _SHAPING}
    result = admin_claims(subject=SUBJECT, tenant_id=TENANT, **shaping)
    for name, value in overrides.items():
        if name in _SHAPING:
            continue
        if value is None:
            result.pop(name, None)
        else:
            result[name] = value
    return result


async def test_valid_token(key: SigningKey) -> None:
    result = await validator(StaticKeys(key)).validate(
        mint(key, claims(scope="admin.read  audit.read"))
    )
    assert result.subject == SUBJECT
    assert result.tenant_id == TENANT
    assert result.scopes == {"admin.read", "audit.read"}
    assert result.assurance is AssuranceLevel.MFA
    assert result.client_id == "admin-console"
    assert result.session_id == session_sid(result.subject)


async def test_application_at_jwt_typ_is_accepted(key: SigningKey) -> None:
    token = mint(key, claims(), typ="application/at+jwt")
    assert (await validator(StaticKeys(key)).validate(token)).subject == SUBJECT


@pytest.mark.parametrize("typ", [None, "JWT", "logout+jwt", "id_token"])
async def test_non_access_token_types_are_rejected(key: SigningKey, typ: str | None) -> None:
    with pytest.raises(InvalidTokenError, match="typ"):
        await validator(StaticKeys(key)).validate(mint(key, claims(), typ=typ))


async def test_wrong_issuer(key: SigningKey) -> None:
    token = mint(key, claims(iss="https://evil.example.com/iam"))
    with pytest.raises(InvalidTokenError):
        await validator(StaticKeys(key)).validate(token)


@pytest.mark.parametrize(
    "aud", ["https://other.api.example.com", [ADMIN_AUDIENCE], [ADMIN_AUDIENCE, "https://x"]]
)
async def test_audience_must_be_exactly_one_string(key: SigningKey, aud: object) -> None:
    with pytest.raises(InvalidTokenError):
        await validator(StaticKeys(key)).validate(mint(key, claims(aud=aud)))


async def test_expired_beyond_skew(key: SigningKey) -> None:
    now = int(time.time())
    token = mint(key, claims(now=now - 400, lifetime_seconds=300))  # expired 100 s ago
    with pytest.raises(InvalidTokenError, match="Expired"):
        await validator(StaticKeys(key)).validate(token)


async def test_expiry_within_skew_is_tolerated(key: SigningKey) -> None:
    now = int(time.time())
    token = mint(key, claims(now=now - 330, lifetime_seconds=300))  # expired 30 s ago
    assert (await validator(StaticKeys(key)).validate(token)).subject == SUBJECT


async def test_not_yet_valid(key: SigningKey) -> None:
    token = mint(key, claims(nbf=int(time.time()) + 300))
    with pytest.raises(InvalidTokenError):
        await validator(StaticKeys(key)).validate(token)


async def test_issued_in_the_future(key: SigningKey) -> None:
    token = mint(key, claims(now=int(time.time()) + 600))
    with pytest.raises(InvalidTokenError):
        await validator(StaticKeys(key)).validate(token)


async def test_lifetime_above_platform_maximum(key: SigningKey) -> None:
    with pytest.raises(InvalidTokenError, match="lifetime"):
        await validator(StaticKeys(key)).validate(mint(key, claims(lifetime_seconds=3600)))


@pytest.mark.parametrize(
    "missing", ["iss", "sub", "aud", "exp", "iat", "jti", "client_id", "tenant_id", "scope"]
)
async def test_required_claims(key: SigningKey, missing: str) -> None:
    token = mint(key, claims(**{missing: None}))
    with pytest.raises(InvalidTokenError):
        await validator(StaticKeys(key)).validate(token)


@pytest.mark.parametrize(
    "overrides",
    [
        {"sub": "not-a-uuid"},
        {"tenant_id": "not-a-uuid"},
        {"scope": ["admin.read"]},
        {"auth_time": "yesterday"},
        {"iat": 1.5},
    ],
)
async def test_malformed_claims(key: SigningKey, overrides: dict[str, Any]) -> None:
    with pytest.raises(InvalidTokenError):
        await validator(StaticKeys(key)).validate(mint(key, claims(**overrides)))


async def test_bad_signature(key: SigningKey, other_key: SigningKey) -> None:
    forged = mint(other_key, claims(), kid=key.kid)  # signed by another key, claims key's kid
    with pytest.raises(InvalidTokenError):
        await validator(StaticKeys(key)).validate(forged)


async def test_tampered_payload(key: SigningKey) -> None:
    header, _, signature = mint(key, claims()).split(".")
    payload = claims(scope="admin.write", sub=str(uuid.uuid4()))
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    with pytest.raises(InvalidTokenError):
        await validator(StaticKeys(key)).validate(f"{header}.{body}.{signature}")


async def test_alg_none_is_rejected(key: SigningKey) -> None:
    unsigned = jwt.encode(claims(), "", algorithm="none", headers={"kid": key.kid, "typ": "at+jwt"})
    with pytest.raises(InvalidTokenError, match="algorithm"):
        await validator(StaticKeys(key)).validate(unsigned)


async def test_hs256_key_confusion_is_rejected(key: SigningKey) -> None:
    # Classic attack: sign with HMAC using the public key bytes as the secret.
    public_pem = key.public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    token = _hmac_token(claims(), public_pem, kid=key.kid)
    with pytest.raises(InvalidTokenError, match="algorithm"):
        await validator(StaticKeys(key)).validate(token)


def _hmac_token(payload: dict[str, Any], secret: bytes, *, kid: str) -> str:
    import hashlib  # noqa: PLC0415
    import hmac  # noqa: PLC0415

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    header = b64(json.dumps({"alg": "HS256", "typ": "at+jwt", "kid": kid}).encode())
    body = b64(json.dumps(payload).encode())
    sig = hmac.new(secret, f"{header}.{body}".encode(), hashlib.sha256).digest()
    return f"{header}.{body}.{b64(sig)}"


@pytest.mark.parametrize("header", ["jku", "x5u", "jwk", "x5c"])
async def test_token_supplied_key_material_is_rejected(key: SigningKey, header: str) -> None:
    token = mint(key, claims(), extra_headers={header: "https://evil.example.com/keys"})
    with pytest.raises(InvalidTokenError, match="never trusted"):
        await validator(StaticKeys(key)).validate(token)


async def test_missing_kid(key: SigningKey) -> None:
    with pytest.raises(InvalidTokenError, match="kid"):
        await validator(StaticKeys(key)).validate(mint(key, claims(), kid=""))


async def test_unknown_kid_refreshes_once_then_rejects(
    key: SigningKey, other_key: SigningKey
) -> None:
    keys = StaticKeys(key)
    with pytest.raises(InvalidTokenError, match="unknown signing key"):
        await validator(keys).validate(mint(other_key, claims()))
    assert keys.refreshes == 1


async def test_unknown_kid_accepted_after_rotation_refresh(
    key: SigningKey, other_key: SigningKey
) -> None:
    keys = StaticKeys(key)
    keys.pending[other_key.kid] = other_key.public_key  # newly published key
    result = await validator(keys).validate(mint(other_key, claims()))
    assert result.subject == SUBJECT
    assert keys.refreshes == 1


@pytest.mark.parametrize("garbage", ["", "abc", "a.b.c", "eyJhbGciOiJSUzI1NiJ9..sig"])
async def test_malformed_tokens(key: SigningKey, garbage: str) -> None:
    with pytest.raises(InvalidTokenError):
        await validator(StaticKeys(key)).validate(garbage)


@pytest.mark.parametrize(
    ("acr", "level"),
    [
        (AssuranceLevel.PHISHING_RESISTANT_MFA.acr, AssuranceLevel.PHISHING_RESISTANT_MFA),
        ("urn:central-iam:assurance:bogus", AssuranceLevel.UNKNOWN),
        ("http://schemas.openid.net/pape/policies/2007/06/multi-factor", AssuranceLevel.UNKNOWN),
        (None, AssuranceLevel.UNKNOWN),
    ],
)
async def test_assurance_parsing_fails_closed(
    key: SigningKey, acr: str | None, level: AssuranceLevel
) -> None:
    result = await validator(StaticKeys(key)).validate(mint(key, claims(acr=acr)))
    assert result.assurance is level


def test_public_jwk_loading_rules(key: SigningKey) -> None:
    assert load_public_jwk(key.public_jwk()).key_size == 3072
    small = SigningKey.generate("small", bits=2048)
    with pytest.raises(ValueError, match="3072"):
        load_public_jwk(small.public_jwk())
    with pytest.raises(ValueError, match="public"):
        load_public_jwk({**key.public_jwk(), "d": "private"})
    with pytest.raises(ValueError, match="RSA"):
        load_public_jwk({"kty": "EC", "crv": "P-256", "x": "a", "y": "b"})
