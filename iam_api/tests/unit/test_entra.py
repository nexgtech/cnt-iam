"""Entra metadata, keys and ID-token validation (Sprint 2 step 2; SDD §4.3, ADR-019)."""

import json
import time
import warnings
from typing import Any
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

import httpx
import jwt
import pytest

from app.domains.federation.entra import (
    EntraDirectory,
    EntraTokenError,
    EntraTokenValidator,
    EntraUnavailableError,
)
from app.domains.federation.models import ENTRA_CONSUMERS_TENANT_ID, entra_issuer
from tests.tokens import SigningKey

TID = UUID("7d2c5a1e-4b8f-4f5e-9a3c-1f0e6d7b8a90")
# Derived, not a literal: a fixed fake Entra application (client) ID for these tests.
CLIENT_ID = str(uuid5(NAMESPACE_URL, "https://tests.central-iam.invalid/entra-client"))
NONCE = "test-nonce-for-unit-tests"
OID = "0b6f3c2a-8d4e-4a71-9e15-6c2d8f4b1a07"
ISSUER = entra_issuer(TID)
HOST = "https://login.microsoftonline.com"


class FakeEntra:
    """Serves metadata and JWKS for one directory; counts requests."""

    def __init__(self, *keys: SigningKey) -> None:
        self.keys = list(keys)
        self.metadata: dict[str, Any] = {
            "issuer": ISSUER,
            "authorization_endpoint": f"{HOST}/{TID}/oauth2/v2.0/authorize",
            "token_endpoint": f"{HOST}/{TID}/oauth2/v2.0/token",
            "jwks_uri": f"{HOST}/{TID}/discovery/v2.0/keys",
            "end_session_endpoint": f"{HOST}/{TID}/oauth2/v2.0/logout",
        }
        self.requests: list[str] = []
        self.fail = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(str(request.url))
        if self.fail:
            return httpx.Response(503)
        if str(request.url) == f"{ISSUER}/.well-known/openid-configuration":
            return httpx.Response(200, json=self.metadata)
        if str(request.url) == self.metadata["jwks_uri"]:
            jwks = [{**k.public_jwk(), "x5t": "thumb"} for k in self.keys]
            return httpx.Response(200, json={"keys": jwks})
        return httpx.Response(404)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture(scope="module")
def key() -> SigningKey:
    return SigningKey.generate("entra-k1", bits=2048)


def setup(
    *keys: SigningKey, clock: Clock | None = None
) -> tuple[FakeEntra, EntraDirectory, EntraTokenValidator]:
    fake = FakeEntra(*keys)
    http = httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))
    directory = EntraDirectory(http, clock=clock or Clock())
    return fake, directory, EntraTokenValidator(directory)


def claims(**changes: Any) -> dict[str, Any]:
    now = int(time.time())
    base = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "exp": now + 3600,
        "iat": now,
        "nbf": now,
        "tid": str(TID),
        "oid": OID,
        "sub": "pairwise-sub-value",
        "nonce": NONCE,
        "ver": "2.0",
        "acct": 0,
        "name": "Ada Lovelace",
        "preferred_username": "ada@contoso.com",
        "email": "ada@contoso.com",
        "roles": ["CentralIAM.User"],
        "acrs": ["c1"],
        "amr": ["pwd", "mfa"],
        "auth_time": now - 30,
    }
    base.update(changes)
    return {k: v for k, v in base.items() if v is not None}


def token(key: SigningKey, payload: dict[str, Any], **header: Any) -> str:
    return jwt.PyJWS().encode(
        json.dumps(payload).encode(),
        key.private_key,
        algorithm="RS256",
        headers={"kid": key.kid, **header},
    )


async def validate(validator: EntraTokenValidator, tok: str, **kw: Any) -> Any:
    return await validator.validate_id_token(
        tok, tid=kw.get("tid", TID), client_id=CLIENT_ID, nonce=kw.get("nonce", NONCE)
    )


# ---------------------------------------------------------------- happy path


async def test_valid_id_token(key: SigningKey) -> None:
    _, _, validator = setup(key)
    identity = await validate(validator, token(key, claims()))
    assert (identity.issuer, identity.tid, identity.oid) == (ISSUER, TID, UUID(OID))
    assert identity.is_guest is False and identity.roles == ("CentralIAM.User",)
    assert identity.acrs == ("c1",) and identity.amr == ("pwd", "mfa")
    assert identity.email == "ada@contoso.com" and identity.sub == "pairwise-sub-value"


@pytest.mark.parametrize(("acct", "guest"), [(0, False), (1, True), (None, True), ("0", True)])
async def test_guest_detection_fails_closed(key: SigningKey, acct: Any, guest: bool) -> None:
    _, _, validator = setup(key)
    assert (await validate(validator, token(key, claims(acct=acct)))).is_guest is guest


# ---------------------------------------------------------------- rejections


@pytest.mark.parametrize(
    ("name", "changes"),
    [
        ("issuer of another directory", {"iss": entra_issuer(uuid4())}),
        ("common endpoint issuer", {"iss": f"{HOST}/common/v2.0"}),
        ("v1 issuer", {"iss": f"https://sts.windows.net/{TID}/"}),
        ("tid of another directory", {"tid": str(uuid4())}),
        ("wrong audience", {"aud": str(uuid4())}),
        ("audience list", {"aud": [CLIENT_ID]}),
        ("wrong nonce", {"nonce": "other"}),
        ("missing nonce", {"nonce": None}),
        ("missing oid", {"oid": None}),
        ("oid not a UUID", {"oid": "not-a-uuid"}),
        ("v1.0 token", {"ver": "1.0"}),
        ("expired", {"exp": int(time.time()) - 120}),
        ("not yet valid", {"nbf": int(time.time()) + 600}),
        ("issued in the future", {"iat": int(time.time()) + 600}),
        ("roles not a list", {"roles": "CentralIAM.User"}),
        ("auth_time not an integer", {"auth_time": "yesterday"}),
    ],
)
async def test_rejected_claims(key: SigningKey, name: str, changes: dict[str, Any]) -> None:
    _, _, validator = setup(key)
    with pytest.raises(EntraTokenError):
        await validate(validator, token(key, claims(**changes)))


async def test_identity_is_never_found_by_email_or_sub(key: SigningKey) -> None:
    """Same email and sub but a different oid: a different identity (ADR-019)."""
    _, _, validator = setup(key)
    first = await validate(validator, token(key, claims()))
    other = await validate(validator, token(key, claims(oid=str(uuid4()))))
    assert first.email == other.email and first.sub == other.sub
    assert first.oid != other.oid


@pytest.mark.parametrize(
    "header",
    [
        {"alg": "HS256"},
        {"jku": f"{HOST}/evil"},
        {"x5u": f"{HOST}/evil"},
        {"jwk": {"kty": "RSA"}},
        {"x5c": ["MII"]},
    ],
)
async def test_rejected_headers(key: SigningKey, header: dict[str, Any]) -> None:
    _, _, validator = setup(key)
    alg = header.pop("alg", "RS256")
    if alg == "HS256":
        tok = jwt.encode(claims(), "x" * 32, algorithm="HS256", headers={"kid": key.kid})
    else:
        tok = token(key, claims(), **header)
    with pytest.raises(EntraTokenError):
        await validate(validator, tok)


async def test_signature_from_another_key_is_rejected(key: SigningKey) -> None:
    impostor = SigningKey.generate(key.kid, bits=2048)  # same kid, different key
    _, _, validator = setup(key)
    with pytest.raises(EntraTokenError):
        await validate(validator, token(impostor, claims()))


async def test_duplicate_members_are_rejected(key: SigningKey) -> None:
    _, _, validator = setup(key)
    good = token(key, claims())
    header_b64, payload_b64, sig = good.split(".")
    import base64  # noqa: PLC0415

    payload = base64.urlsafe_b64decode(payload_b64 + "==").decode()
    dup = payload[:-1] + f', "oid": "{uuid4()}"}}'
    forged = ".".join(
        [header_b64, base64.urlsafe_b64encode(dup.encode()).rstrip(b"=").decode(), sig]
    )
    with pytest.raises(EntraTokenError):
        await validate(validator, forged)


async def test_consumer_directory_is_never_federated(key: SigningKey) -> None:
    _, _, validator = setup(key)
    with pytest.raises(EntraTokenError, match="consumer"):
        await validate(validator, token(key, claims()), tid=ENTRA_CONSUMERS_TENANT_ID)


# ---------------------------------------------------------------- metadata and keys


async def test_metadata_is_fetched_only_from_the_tenant_issuer_and_cached(key: SigningKey) -> None:
    clock = Clock()
    fake, directory, _ = setup(key, clock=clock)
    metadata = await directory.metadata(TID)
    assert metadata.token_endpoint.endswith("/oauth2/v2.0/token")
    await directory.metadata(TID)
    assert fake.requests == [f"{ISSUER}/.well-known/openid-configuration"]
    clock.now += 24 * 3600
    await directory.metadata(TID)
    assert len(fake.requests) == 2


@pytest.mark.parametrize(
    "changes",
    [
        {"issuer": entra_issuer(uuid4())},
        {"jwks_uri": "https://evil.example.com/keys"},
        {"token_endpoint": "http://login.microsoftonline.com/x/token"},
        {"authorization_endpoint": "https://login.microsoftonline.com.evil.com/a"},
    ],
)
async def test_metadata_outside_the_allowlist_is_refused(
    key: SigningKey, changes: dict[str, Any]
) -> None:
    fake, directory, _ = setup(key)
    fake.metadata.update(changes)
    with pytest.raises(EntraUnavailableError):
        await directory.metadata(TID)
    assert all(url.startswith(HOST) for url in fake.requests)


async def test_unknown_kid_refreshes_once_then_is_rate_limited(key: SigningKey) -> None:
    clock = Clock()
    fake, _, validator = setup(key, clock=clock)
    await validate(validator, token(key, claims()))
    rotated = SigningKey.generate("entra-k2", bits=2048)
    fake.keys.append(rotated)
    clock.now += 61  # past the minimum refresh interval
    await validate(validator, token(rotated, claims()))  # one refresh picks up the new key
    jwks_calls = sum(url.endswith("/keys") for url in fake.requests)
    stranger = SigningKey.generate("entra-unknown", bits=2048)
    for _ in range(5):  # a flood of unknown kids within the interval
        with pytest.raises(EntraTokenError, match="unknown signing key"):
            await validate(validator, token(stranger, claims()))
    assert sum(url.endswith("/keys") for url in fake.requests) == jwks_calls


async def test_entra_unreachable(key: SigningKey) -> None:
    fake, _, validator = setup(key)
    fake.fail = True
    with pytest.raises(EntraUnavailableError):
        await validate(validator, token(key, claims()))


async def test_weak_and_non_rsa_keys_are_ignored() -> None:
    weak = SigningKey.generate("weak", bits=1024)
    _, _, validator = setup(weak)
    with warnings.catch_warnings():  # crafting the weak token on purpose
        warnings.simplefilter("ignore", jwt.warnings.InsecureKeyLengthWarning)
        weak_token = token(weak, claims())
    with pytest.raises(EntraUnavailableError, match="no usable"):
        await validate(validator, weak_token)
