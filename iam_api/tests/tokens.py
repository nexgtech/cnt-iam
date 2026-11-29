"""Test-only token minting. Mirrors the access-token contract in SDD §7.3."""

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from app.security.assurance import AssuranceLevel

ISSUER = "http://localhost:8000/iam"
ADMIN_AUDIENCE = f"{ISSUER}/api"


@dataclass
class SigningKey:
    """A test RSA key with its kid and public JWK."""

    kid: str
    private_key: RSAPrivateKey
    public_key: RSAPublicKey = field(init=False)

    def __post_init__(self) -> None:
        self.public_key = self.private_key.public_key()

    @classmethod
    def generate(cls, kid: str, bits: int = 3072) -> "SigningKey":
        return cls(kid=kid, private_key=rsa.generate_private_key(65537, bits))

    def public_jwk(self) -> dict[str, Any]:
        jwk: dict[str, Any] = jwt.algorithms.RSAAlgorithm.to_jwk(self.public_key, as_dict=True)
        jwk.update({"kid": self.kid, "alg": "RS256", "use": "sig"})
        return jwk


def session_sid(principal: uuid.UUID) -> str:
    """The SSO session id ``make_admin`` opens for ``principal`` (tests only)."""
    return f"sid-{principal.hex}"


def admin_claims(
    *,
    subject: uuid.UUID,
    tenant_id: uuid.UUID,
    scope: str = "admin.read admin.write audit.read",
    assurance: AssuranceLevel = AssuranceLevel.MFA,
    auth_age_seconds: int = 0,
    lifetime_seconds: int = 300,
    now: int | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    issued = int(time.time()) if now is None else now
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "sub": str(subject),
        "aud": ADMIN_AUDIENCE,
        "client_id": "admin-console",
        "tenant_id": str(tenant_id),
        "scope": scope,
        "iat": issued,
        "exp": issued + lifetime_seconds,
        "jti": str(uuid.uuid4()),
        "auth_time": issued - auth_age_seconds,
        "acr": assurance.acr,
        "sid": session_sid(subject),
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def mint(
    key: SigningKey,
    claims: dict[str, Any],
    *,
    typ: str | None = "at+jwt",
    alg: str = "RS256",
    kid: str | None = None,
    extra_headers: dict[str, Any] | None = None,
) -> str:
    headers: dict[str, Any] = {"kid": key.kid if kid is None else kid}
    if typ is not None:
        headers["typ"] = typ
    headers.update(extra_headers or {})
    return jwt.encode(claims, key.private_key, algorithm=alg, headers=headers)
