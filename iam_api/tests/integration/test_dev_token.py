"""The local dev signer: key registration and token minting."""

from pathlib import Path
from typing import Any
from uuid import uuid4

import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from app.security.assurance import AssuranceLevel
from app.security.keys import DEV_KEY_REFERENCE_PREFIX
from app.security.tokens import AccessTokenValidator
from devtools.dev_token import (
    DevKey,
    DevTokenError,
    keygen,
    load_active_dev_key,
    mint,
    open_session,
)
from tests.integration.conftest import Platform
from tests.tokens import ADMIN_AUDIENCE, ISSUER

pytestmark = pytest.mark.integration


class _OneKey:
    def __init__(self, kid: str, key: RSAPublicKey) -> None:
        self._kid, self._key = kid, key

    async def get(self, kid: str) -> RSAPublicKey | None:
        return self._key if kid == self._kid else None

    async def refresh(self) -> None:
        return None


def test_keygen_refuses_when_a_real_key_is_active(
    superuser: psycopg.Connection[Any], platform: Platform, tmp_path: Path
) -> None:
    # The platform fixture registered a non-dev ('akv-key:') ACTIVE key.
    with pytest.raises(DevTokenError, match="non-dev signing key"):
        keygen(superuser, tmp_path)
    assert not list(tmp_path.glob("*.pem"))


async def test_keygen_and_mint_round_trip(
    superuser: psycopg.Connection[Any], platform: Platform, tmp_path: Path
) -> None:
    with pytest.raises(_Rollback), superuser.transaction():
        # Make room: the vault key steps down for the duration of this test only.
        superuser.execute(
            "UPDATE central_iam.signing_keys SET status = 'RETIRING' WHERE kid = %s",
            (platform.key.kid,),
        )
        kid = keygen(superuser, tmp_path)
        assert kid.startswith("dev-local-")
        pem = tmp_path / f"{kid}.pem"
        assert pem.stat().st_mode & 0o777 == 0o600

        row = superuser.execute(
            "SELECT key_reference, status, public_jwk ? 'd' "
            "FROM central_iam.signing_keys WHERE kid = %s",
            (kid,),
        ).fetchone()
        assert row == (f"{DEV_KEY_REFERENCE_PREFIX}{kid}", "ACTIVE", False)

        assert keygen(superuser, tmp_path) == kid  # idempotent without --rotate
        rotated = keygen(superuser, tmp_path, rotate=True)
        assert rotated != kid
        old = superuser.execute(
            "SELECT status FROM central_iam.signing_keys WHERE kid = %s", (kid,)
        ).fetchone()
        assert old == ("RETIRED",)

        key = load_active_dev_key(superuser, tmp_path)
        assert key.kid == rotated
        subject = uuid4()
        token = mint(
            key,
            issuer=ISSUER,
            audience=ADMIN_AUDIENCE,
            subject=subject,
            tenant_id=platform.tenant_id,
            auth_age_seconds=30,
        )
        validator = AccessTokenValidator(
            issuer=ISSUER,
            audience=ADMIN_AUDIENCE,
            keys=_OneKey(key.kid, key.private_key.public_key()),
        )
        claims = await validator.validate(token)
        assert claims.subject == subject
        assert claims.assurance is AssuranceLevel.MFA
        raise _Rollback


class _Rollback(Exception):  # noqa: N818 - control flow for the test transaction
    pass


def test_load_fails_without_an_active_dev_key(
    superuser: psycopg.Connection[Any], platform: Platform, tmp_path: Path
) -> None:
    with pytest.raises(DevTokenError, match="no ACTIVE dev signing key"):
        load_active_dev_key(superuser, tmp_path)


def test_mint_enforces_platform_lifetime_maximum(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: PLC0415

    key = DevKey(kid="k", private_key=rsa.generate_private_key(65537, 3072))
    with pytest.raises(DevTokenError, match="lifetime"):
        mint(
            key,
            issuer=ISSUER,
            audience=ADMIN_AUDIENCE,
            subject=uuid4(),
            tenant_id=uuid4(),
            lifetime_seconds=3600,
        )


def test_open_session_backs_dev_tokens(
    superuser: psycopg.Connection[Any], platform: Platform, make_admin: Any
) -> None:
    principal = make_admin("PLATFORM_ADMIN")
    sid = open_session(superuser, tenant_id=platform.tenant_id, principal_id=principal)
    row = superuser.execute(
        "SELECT status, principal_id, auth_time_source FROM central_iam.sso_sessions WHERE sid = %s",
        (sid,),
    ).fetchone()
    assert row == ("ACTIVE", principal, "UPSTREAM_CLAIM")


def test_open_session_needs_an_active_membership(
    superuser: psycopg.Connection[Any], platform: Platform, make_admin: Any
) -> None:
    principal = make_admin("PLATFORM_ADMIN", membership_status=None)
    with pytest.raises(DevTokenError, match="ACTIVE membership"):
        open_session(superuser, tenant_id=platform.tenant_id, principal_id=principal)
