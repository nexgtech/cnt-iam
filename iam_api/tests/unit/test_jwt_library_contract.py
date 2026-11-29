"""Library contract: PyJWT behaviour Central IAM relies on (Sprint 1 step 12, ADR-038).

Hostile tokens are built with the raw JWS API, as an attacker would build them,
so a library upgrade that changes any of these behaviours fails here.
"""

import base64
import json
import time
import uuid
from typing import Any

import jwt
import pytest

from app.security.tokens import AccessTokenValidator, InvalidTokenError
from tests.tokens import ADMIN_AUDIENCE, ISSUER, SigningKey, admin_claims
from tests.unit.test_tokens import StaticKeys

SUBJECT = uuid.UUID("11111111-1111-4111-8111-111111111111")
TENANT = uuid.UUID("22222222-2222-4222-8222-222222222222")


@pytest.fixture(scope="module")
def key() -> SigningKey:
    return SigningKey.generate("contract-1")


def raw_token(key: SigningKey, payload: dict[str, Any], **header: Any) -> str:
    headers = {"kid": key.kid, "typ": "at+jwt", **header}
    return jwt.PyJWS().encode(
        json.dumps(payload).encode(), key.private_key, algorithm="RS256", headers=headers
    )


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def base_claims(**changes: Any) -> dict[str, Any]:
    return {**admin_claims(subject=SUBJECT, tenant_id=TENANT), **changes}


async def check(key: SigningKey, token: str) -> None:
    await AccessTokenValidator(
        issuer=ISSUER, audience=ADMIN_AUDIENCE, keys=StaticKeys(key)
    ).validate(token)


async def test_baseline_token_is_accepted(key: SigningKey) -> None:
    await check(key, raw_token(key, base_claims()))


@pytest.mark.parametrize(
    ("name", "changes"),
    [
        ("iss as a list", {"iss": [ISSUER]}),
        ("iss prefix (CVE-2024-53861 class)", {"iss": ISSUER[:-1]}),
        ("iss with a suffix", {"iss": ISSUER + "x"}),
        ("aud list with ours first", {"aud": [ADMIN_AUDIENCE, "https://other.example.com"]}),
        ("exp as a float", {"exp": int(time.time()) + 300.5}),
        ("iat as a string", {"iat": str(int(time.time()))}),
    ],
)
async def test_claim_shapes_are_rejected(
    key: SigningKey, name: str, changes: dict[str, Any]
) -> None:
    with pytest.raises(InvalidTokenError):
        await check(key, raw_token(key, base_claims(**changes)))


@pytest.mark.parametrize(
    "header",
    [
        {"crit": ["x-unknown"], "x-unknown": 1},  # RFC 7515 §4.1.11: must understand crit
        {"b64": False, "crit": ["b64"]},  # RFC 7797 unencoded payload
        {"alg": "PS256"},  # only RS256 (ADR-024)
        {"typ": "JWT"},  # ID-token type
    ],
)
async def test_header_variants_are_rejected(key: SigningKey, header: dict[str, Any]) -> None:
    alg = header.pop("alg", "RS256")
    headers = {"kid": key.kid, "typ": "at+jwt", **header}
    token = jwt.PyJWS().encode(
        json.dumps(base_claims()).encode(), key.private_key, algorithm=alg, headers=headers
    )
    with pytest.raises(InvalidTokenError):
        await check(key, token)


@pytest.mark.parametrize("segment", ["header", "payload"])
async def test_duplicate_json_members_are_rejected(key: SigningKey, segment: str) -> None:
    """A validly signed token whose JSON repeats a member: never accepted, whichever
    value a parser would pick."""
    claims = base_claims()
    payload_json = json.dumps(claims)
    header_json = json.dumps({"alg": "RS256", "kid": key.kid, "typ": "at+jwt"})
    if segment == "header":
        header_json = header_json[:-1] + ', "typ": "at+jwt"}'
    else:
        payload_json = payload_json[:-1] + f', "sub": "{SUBJECT}"}}'
    signing_input = f"{b64(header_json.encode())}.{b64(payload_json.encode())}"
    signature = jwt.algorithms.RSAAlgorithm(jwt.algorithms.RSAAlgorithm.SHA256).sign(
        signing_input.encode(), key.private_key
    )
    with pytest.raises(InvalidTokenError):
        await check(key, f"{signing_input}.{b64(signature)}")
