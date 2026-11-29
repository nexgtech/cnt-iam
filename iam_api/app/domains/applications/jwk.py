"""Validation of client public keys for ``private_key_jwt`` (RFC 7517/7518/7638, ADR-025).

A key is accepted only if it parses as a real public key with ``cryptography``.
Private members, symmetric keys, weak RSA moduli, certificate chains and unknown
members are rejected, and the stored JWK keeps only allowlisted public members.
"""

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec, rsa

MIN_RSA_BITS = 2048
MAX_RSA_BITS = 8192
MIN_RSA_EXPONENT = 3
PRIVATE_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
_EC_CURVES: dict[str, tuple[ec.EllipticCurve, int, str]] = {
    "P-256": (ec.SECP256R1(), 32, "ES256"),
    "P-384": (ec.SECP384R1(), 48, "ES384"),
    "P-521": (ec.SECP521R1(), 66, "ES512"),
}
_RSA_ALGS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"})
_ALLOWED_MEMBERS = {
    "RSA": frozenset({"kty", "n", "e", "kid", "alg", "use"}),
    "EC": frozenset({"kty", "crv", "x", "y", "kid", "alg", "use"}),
}
_KID = re.compile(r"^[A-Za-z0-9._~:-]{1,255}$")
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")


class JwkError(ValueError):
    """The JWK is not an acceptable public signing key. Never contains key material."""


@dataclass(frozen=True, slots=True)
class PublicJwk:
    """A validated public key, ready to store."""

    jwk: dict[str, str]
    kid: str
    thumbprint: str


def _b64url_bytes(value: Any, member: str) -> bytes:
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise JwkError(f"'{member}' must be base64url without padding")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        raise JwkError(f"'{member}' must be base64url without padding") from None


def thumbprint(jwk: dict[str, str]) -> str:
    """RFC 7638 SHA-256 JWK thumbprint (base64url)."""
    required = ("e", "kty", "n") if jwk["kty"] == "RSA" else ("crv", "kty", "x", "y")
    canonical = json.dumps({k: jwk[k] for k in required}, separators=(",", ":"), sort_keys=True)
    digest = hashlib.sha256(canonical.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _rsa(raw: dict[str, Any]) -> dict[str, str]:
    n = int.from_bytes(_b64url_bytes(raw.get("n"), "n"), "big")
    e = int.from_bytes(_b64url_bytes(raw.get("e"), "e"), "big")
    if not MIN_RSA_BITS <= n.bit_length() <= MAX_RSA_BITS:
        raise JwkError(f"RSA keys must be {MIN_RSA_BITS}-{MAX_RSA_BITS} bits")
    if e < MIN_RSA_EXPONENT or e % 2 == 0:
        raise JwkError("RSA exponent is not valid")
    try:
        rsa.RSAPublicNumbers(e, n).public_key()
    except ValueError:
        raise JwkError("the RSA key is not valid") from None
    if "alg" in raw and raw["alg"] not in _RSA_ALGS:
        raise JwkError("'alg' must be an RSA signature algorithm (RS*/PS*)")
    return {"kty": "RSA", "n": str(raw["n"]), "e": str(raw["e"])}


def _ec(raw: dict[str, Any]) -> dict[str, str]:
    crv = raw.get("crv")
    if crv not in _EC_CURVES:
        raise JwkError("'crv' must be P-256, P-384 or P-521")
    curve, size, alg = _EC_CURVES[crv]
    x, y = _b64url_bytes(raw.get("x"), "x"), _b64url_bytes(raw.get("y"), "y")
    if len(x) != size or len(y) != size:
        raise JwkError(f"'x' and 'y' must be {size} bytes for {crv}")
    try:
        ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"), int.from_bytes(y, "big"), curve
        ).public_key()
    except ValueError:
        raise JwkError("the EC point is not on the curve") from None
    if "alg" in raw and raw["alg"] != alg:
        raise JwkError(f"'alg' must be {alg} for {crv}")
    return {"kty": "EC", "crv": crv, "x": str(raw["x"]), "y": str(raw["y"])}


def validate_public_jwk(raw: dict[str, Any]) -> PublicJwk:
    """Validate a client public key and return its canonical form.

    ``kid`` defaults to the RFC 7638 thumbprint when absent.

    Raises:
        JwkError: If the key is private, symmetric, weak, malformed or unsupported.
    """
    if PRIVATE_MEMBERS & raw.keys():
        raise JwkError(
            "the JWK contains private or symmetric key material; send only the public key"
        )
    kty = raw.get("kty")
    if kty not in _ALLOWED_MEMBERS:
        raise JwkError("'kty' must be RSA or EC")
    unknown = raw.keys() - _ALLOWED_MEMBERS[kty]
    if unknown:
        raise JwkError(f"unsupported JWK members: {', '.join(sorted(unknown))}")
    if raw.get("use", "sig") != "sig":
        raise JwkError("'use' must be 'sig'")
    jwk = _rsa(raw) if kty == "RSA" else _ec(raw)
    key_thumbprint = thumbprint(jwk)
    kid = raw.get("kid", key_thumbprint)
    if not isinstance(kid, str) or not _KID.fullmatch(kid):
        raise JwkError("'kid' must be 1-255 characters of A-Z a-z 0-9 . _ ~ : -")
    jwk["kid"] = kid
    jwk["use"] = "sig"
    if "alg" in raw:
        jwk["alg"] = str(raw["alg"])
    return PublicJwk(jwk=jwk, kid=kid, thumbprint=key_thumbprint)
