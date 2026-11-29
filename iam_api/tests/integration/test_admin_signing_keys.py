"""Signing-key management admin API and public JWKS (Sprint 1 step 10, ADR-024)."""

from collections.abc import Iterator
from typing import Any
from uuid import uuid4

import psycopg
import pytest

from tests.integration.conftest import AdminApi, AdminFactory, Platform
from tests.integration.test_admin_tenants import auth, last_audit
from tests.tokens import SigningKey, admin_claims, mint

pytestmark = pytest.mark.integration

KEYS = "/iam/api/v1/admin/signing-keys"
JWKS = "/iam/jwks"
ME = "/iam/api/v1/admin/me"


@pytest.fixture
def restore_keys(superuser: psycopg.Connection[Any], platform: Platform) -> Iterator[None]:
    """Every other test's admin tokens are signed by the fixture key: whatever a test does
    to the key set, put the fixture key back as the only ACTIVE key afterwards."""
    yield
    with superuser.transaction():
        superuser.execute(
            "UPDATE central_iam.signing_keys SET status = 'RETIRED', retired_at = now() "
            "WHERE kid NOT IN (%s, %s) AND status IN ('PUBLISHED', 'ACTIVE', 'RETIRING')",
            (platform.key.kid, platform.dev_key.kid),
        )
        superuser.execute(
            "UPDATE central_iam.signing_keys SET status = 'ACTIVE' WHERE kid = %s",
            (platform.key.kid,),
        )


@pytest.fixture
def sa(platform: Platform, make_admin: AdminFactory) -> dict[str, str]:
    return auth(platform, make_admin("SECURITY_ADMIN"))


def body(key: SigningKey, **extra: Any) -> dict[str, Any]:
    return {
        "key_reference": f"akv-key:kv-ciam-test/{key.kid}/{uuid4().hex}",
        "public_jwk": key.public_jwk(),
        "reason": "planned rotation",
        **extra,
    }


async def step(
    api: AdminApi, headers: dict[str, str], key_id: str, action: str, **extra: Any
) -> Any:
    return await api.client.post(
        f"{KEYS}/{key_id}/{action}", json={"reason": "planned rotation", **extra}, headers=headers
    )


def backdate(conn: psycopg.Connection[Any], key_id: str, column: str = "published_at") -> None:
    conn.execute(
        f"UPDATE central_iam.signing_keys SET {column} = now() - interval '25 hours' WHERE id = %s",  # noqa: S608 - test-only column name
        (key_id,),
    )


async def register(api: AdminApi, headers: dict[str, str], key: SigningKey) -> dict[str, Any]:
    response = await api.client.post(KEYS, json=body(key), headers=headers)
    assert response.status_code == 201, response.text
    return dict(response.json())


async def test_planned_rotation(
    admin_api: AdminApi,
    sa: dict[str, str],
    platform: Platform,
    superuser: psycopg.Connection[Any],
    restore_keys: None,
) -> None:
    key = SigningKey.generate(f"rot-{uuid4().hex[:8]}")
    registered = await register(admin_api, sa, key)
    assert registered["status"] == "GENERATED" and registered["key_size"] == 3072
    assert registered["public_key_thumbprint"] and not registered["dev_key"]
    jwks = (await admin_api.client.get(JWKS)).json()["keys"]
    assert key.kid not in {k["kid"] for k in jwks}  # not trusted until published

    published = await step(admin_api, sa, registered["id"], "publish")
    assert published.status_code == 200 and published.json()["status"] == "PUBLISHED"
    response = await admin_api.client.get(JWKS)
    assert response.headers["cache-control"] == "public, max-age=300"
    published_jwk = next(k for k in response.json()["keys"] if k["kid"] == key.kid)
    assert set(published_jwk) == {"kty", "use", "alg", "kid", "n", "e"}  # public members only

    too_soon = await step(admin_api, sa, registered["id"], "activate")
    assert too_soon.status_code == 409 and too_soon.json()["code"] == "KEY_NOT_READY"

    backdate(superuser, registered["id"])
    activated = await step(admin_api, sa, registered["id"], "activate")
    assert activated.status_code == 200, activated.text
    assert activated.json()["status"] == "ACTIVE"
    old = superuser.execute(
        "SELECT status FROM central_iam.signing_keys WHERE kid = %s", (platform.key.kid,)
    ).fetchone()
    assert old == ("RETIRING",)  # still verifies the tokens it signed
    assert (await admin_api.client.get(ME, headers=sa)).status_code == 200

    active_retire = await step(admin_api, sa, registered["id"], "retire")
    assert active_retire.status_code == 409 and active_retire.json()["code"] == "ACTIVE_KEY"

    events = superuser.execute(
        "SELECT event_type FROM central_iam.key_rotation_events WHERE signing_key_id = %s "
        "ORDER BY occurred_at",
        (registered["id"],),
    ).fetchall()
    assert [e[0] for e in events] == ["GENERATED", "PUBLISHED", "ACTIVATED"]
    audit = last_audit(superuser, registered["id"], "signing_key.activate")
    assert audit is not None and audit[0] == "SUCCESS"


async def test_retiring_key_keeps_24h_overlap(
    admin_api: AdminApi, sa: dict[str, str], superuser: psycopg.Connection[Any], restore_keys: None
) -> None:
    first = await register(admin_api, sa, SigningKey.generate(f"a-{uuid4().hex[:8]}"))
    second = await register(admin_api, sa, SigningKey.generate(f"b-{uuid4().hex[:8]}"))
    for key in (first, second):
        await step(admin_api, sa, key["id"], "publish")
        backdate(superuser, key["id"])
    assert (await step(admin_api, sa, first["id"], "activate")).status_code == 200
    assert (
        await step(admin_api, sa, second["id"], "activate")
    ).status_code == 200  # first -> RETIRING

    early = await step(admin_api, sa, first["id"], "retire")
    assert early.status_code == 409 and early.json()["code"] == "KEY_STILL_IN_OVERLAP"
    # key_rotation_events is append-only: lift the guard briefly to backdate the RETIRING event.
    superuser.execute(
        "ALTER TABLE central_iam.key_rotation_events DISABLE TRIGGER trg_key_rotation_events_append_only"
    )
    try:
        superuser.execute(
            "UPDATE central_iam.key_rotation_events SET occurred_at = now() - interval '25 hours' "
            "WHERE signing_key_id = %s AND event_type = 'RETIRING'",
            (first["id"],),
        )
    finally:
        superuser.execute(
            "ALTER TABLE central_iam.key_rotation_events ENABLE TRIGGER trg_key_rotation_events_append_only"
        )
    retired = await step(admin_api, sa, first["id"], "retire")
    assert retired.status_code == 200 and retired.json()["status"] == "RETIRED"
    assert first["kid"] not in {k["kid"] for k in (await admin_api.client.get(JWKS)).json()["keys"]}


async def test_compromise_stops_trust_immediately(
    admin_api: AdminApi,
    sa: dict[str, str],
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
    restore_keys: None,
) -> None:
    key = SigningKey.generate(f"cmp-{uuid4().hex[:8]}")
    registered = await register(admin_api, sa, key)
    await step(admin_api, sa, registered["id"], "publish")
    # In production a key is published 24 h before use, far beyond the resolver's cache;
    # here, evict the cache to stand in for that time.
    admin_api.app.state.key_resolver.invalidate()
    # A token signed by the new (published, trusted) key works...
    victim = mint(key, admin_claims(subject=make_admin("AUDITOR"), tenant_id=platform.tenant_id))
    assert (
        await admin_api.client.get(ME, headers={"Authorization": f"Bearer {victim}"})
    ).status_code == 200

    response = await step(
        admin_api, sa, registered["id"], "compromise", reason="key exposed in logs"
    )
    assert response.status_code == 200, response.text
    assert response.json()["key"]["status"] == "COMPROMISED"
    assert response.json()["revoked_sso_sessions"] == 0  # revoke_sessions not requested
    # ...and is refused on the very next request in this process.
    assert (
        await admin_api.client.get(ME, headers={"Authorization": f"Bearer {victim}"})
    ).status_code == 401
    assert key.kid not in {k["kid"] for k in (await admin_api.client.get(JWKS)).json()["keys"]}
    again = await step(admin_api, sa, registered["id"], "compromise", reason="again")
    assert again.status_code == 409


async def test_compromise_can_revoke_every_session(
    admin_api: AdminApi,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
    restore_keys: None,
) -> None:
    from tests.integration.test_admin_applications import (  # noqa: PLC0415
        active_app,
        seed_app_session,
    )
    from tests.integration.test_admin_federation import active_idp, new_tenant  # noqa: PLC0415

    both = auth(platform, make_admin("PLATFORM_ADMIN", "SECURITY_ADMIN"))
    tenant_id = await new_tenant(admin_api, both)
    await active_idp(admin_api, both, tenant_id)
    app = await active_app(admin_api, both)
    seeded = seed_app_session(superuser, tenant_id, app["id"])

    registered = await register(admin_api, both, SigningKey.generate(f"inc-{uuid4().hex[:8]}"))
    await step(admin_api, both, registered["id"], "publish")
    response = await step(
        admin_api, both, registered["id"], "compromise", reason="incident 42", revoke_sessions=True
    )
    assert response.status_code == 200, response.text
    assert response.json()["revoked_sso_sessions"] >= 1
    sso = superuser.execute(
        "SELECT status, revocation_reason FROM central_iam.sso_sessions WHERE id = %s",
        (seeded["sso"],),
    ).fetchone()
    assert sso == ("REVOKED", "signing_key_compromised")


async def test_registration_rules(admin_api: AdminApi, sa: dict[str, str]) -> None:
    key = SigningKey.generate(f"reg-{uuid4().hex[:8]}")
    private = key.public_jwk() | {"d": "AQAB"}
    cases = [
        body(key, public_jwk=private),
        body(SigningKey.generate(f"weak-{uuid4().hex[:8]}", bits=2048)),
        body(key, public_jwk={k: v for k, v in key.public_jwk().items() if k != "kid"}),
        body(key, public_jwk=key.public_jwk() | {"alg": "PS256"}),
    ]
    for case in cases:
        response = await admin_api.client.post(KEYS, json=case, headers=sa)
        assert response.status_code == 422, response.text
        assert "AQAB" not in response.text
    dev = await admin_api.client.post(KEYS, json=body(key, key_reference="dev-local:x"), headers=sa)
    assert dev.status_code == 422
    assert (await admin_api.client.post(KEYS, json=body(key), headers=sa)).status_code == 201
    dup = await admin_api.client.post(KEYS, json=body(key), headers=sa)
    assert dup.status_code == 409 and dup.json()["code"] == "KID_EXISTS"


async def test_roles_and_step_up(
    admin_api: AdminApi, platform: Platform, make_admin: AdminFactory
) -> None:
    auditor = auth(platform, make_admin("AUDITOR"))
    pa = auth(platform, make_admin("PLATFORM_ADMIN"))
    key = SigningKey.generate(f"rbac-{uuid4().hex[:8]}")
    assert (await admin_api.client.get(KEYS, headers=auditor)).status_code == 200
    assert (await admin_api.client.get(KEYS, headers=pa)).status_code == 403
    assert (await admin_api.client.post(KEYS, json=body(key), headers=auditor)).status_code == 403
    sa_id = make_admin("SECURITY_ADMIN")
    stale = auth(platform, sa_id, auth_age_seconds=3600)
    step_up = await admin_api.client.post(KEYS, json=body(key), headers=stale)
    assert step_up.status_code == 401 and 'max_age="900"' in step_up.headers["www-authenticate"]
    assert (await admin_api.client.get(f"{KEYS}/{uuid4()}", headers=auditor)).status_code == 404


async def test_jwks_hides_dev_keys_outside_local(
    database: Any, admin_api: AdminApi, platform: Platform
) -> None:
    from app.domains.keys.service import published_jwks  # noqa: PLC0415

    local = {k["kid"] for k in (await admin_api.client.get(JWKS)).json()["keys"]}
    assert {platform.key.kid, platform.dev_key.kid} <= local  # local: dev keys published
    async with database.platform_transaction() as conn:
        deployed = {k["kid"] for k in await published_jwks(conn, include_dev_keys=False)}
    assert platform.key.kid in deployed and platform.dev_key.kid not in deployed
