"""Audit search admin API (Sprint 1 step 8, ADR-037)."""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest

from app.core.database import Database
from app.core.errors import ApiError
from app.domains.audit import service
from tests.integration.conftest import AdminApi, AdminFactory, Platform
from tests.integration.test_admin_tenants import auth, create

pytestmark = pytest.mark.integration

AUDIT = "/iam/api/v1/admin/audit-events"


@pytest.fixture
def pa_id(make_admin: AdminFactory) -> UUID:
    return make_admin("PLATFORM_ADMIN")


@pytest.fixture
def pa(platform: Platform, pa_id: UUID) -> dict[str, str]:
    return auth(platform, pa_id)


def window(**delta: int) -> dict[str, str]:
    now = datetime.now(UTC)
    return {
        "from": (now - timedelta(**(delta or {"hours": 1}))).isoformat(),
        "to": (now + timedelta(minutes=1)).isoformat(),
    }


async def test_search_finds_events_with_filters(
    admin_api: AdminApi, pa: dict[str, str], pa_id: UUID
) -> None:
    tenant = await create(admin_api, pa)
    response = await admin_api.client.get(
        AUDIT, params={**window(), "resource_id": tenant["id"]}, headers=pa
    )
    assert response.status_code == 200, response.text
    items = response.json()["items"]
    assert [e["action"] for e in items] == ["tenant.create"]
    event = items[0]
    assert event["outcome"] == "SUCCESS" and event["actor_type"] == "PLATFORM_ADMIN"
    assert event["actor_principal_id"] == str(pa_id)
    assert event["tenant_id"] == tenant["id"]
    assert event["after_state"]["tenant_key"] == tenant["tenant_key"]

    by_tenant = (
        await admin_api.client.get(
            AUDIT, params={**window(), "tenant_id": tenant["id"]}, headers=pa
        )
    ).json()
    assert {e["action"] for e in by_tenant["items"]} == {"tenant.create"}
    failures = (
        await admin_api.client.get(
            AUDIT,
            params={**window(), "resource_id": tenant["id"], "outcome": "FAILURE"},
            headers=pa,
        )
    ).json()
    assert failures["items"] == []


async def test_every_admin_role_can_search_but_needs_audit_read_scope(
    admin_api: AdminApi, platform: Platform, make_admin: AdminFactory
) -> None:
    for role in ("AUDITOR", "SECURITY_ADMIN", "PLATFORM_ADMIN"):
        headers = auth(platform, make_admin(role))
        assert (
            await admin_api.client.get(AUDIT, params=window(), headers=headers)
        ).status_code == 200
    no_scope = auth(platform, make_admin("AUDITOR"), scope="admin.read")
    assert (await admin_api.client.get(AUDIT, params=window(), headers=no_scope)).status_code == 403
    assert (await admin_api.client.get(AUDIT, params=window())).status_code == 401


async def test_the_search_itself_is_audited(
    admin_api: AdminApi,
    platform: Platform,
    make_admin: AdminFactory,
    superuser: psycopg.Connection[Any],
) -> None:
    auditor = make_admin("AUDITOR")
    resource = str(uuid4())
    response = await admin_api.client.get(
        AUDIT, params={**window(), "resource_id": resource}, headers=auth(platform, auditor)
    )
    assert response.status_code == 200
    row = superuser.execute(
        "SELECT outcome, resource_type, event_metadata FROM central_iam.audit_events "
        "WHERE action = 'audit.search' AND actor_principal_id = %s",
        (auditor,),
    ).fetchone()
    assert row is not None
    outcome, resource_type, metadata = row
    assert (outcome, resource_type) == ("SUCCESS", "audit_events")
    assert metadata["filters"]["resource_id"] == resource and metadata["returned"] == 0


async def test_pagination_is_newest_first_without_gaps(
    admin_api: AdminApi, pa: dict[str, str], pa_id: UUID
) -> None:
    created = [(await create(admin_api, pa))["id"] for _ in range(5)]
    params = {**window(), "action": "tenant.create", "actor_principal_id": str(pa_id), "limit": 2}
    seen: list[dict[str, Any]] = []
    cursor = None
    while True:
        page = (
            await admin_api.client.get(
                AUDIT, params={**params, **({"cursor": cursor} if cursor else {})}, headers=pa
            )
        ).json()
        seen += page["items"]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert [e["resource_id"] for e in seen] == list(reversed(created))
    times = [e["occurred_at"] for e in seen]
    assert times == sorted(times, reverse=True)


@pytest.mark.parametrize(
    "params",
    [
        {"from": "2026-01-01T00:00:00+00:00", "to": "2026-06-01T00:00:00+00:00"},  # > 93 days
        {"from": "2026-02-01T00:00:00+00:00", "to": "2026-01-01T00:00:00+00:00"},  # to before from
        {"from": "2026-01-01T00:00:00", "to": "2026-01-02T00:00:00"},  # no timezone
        {"action": "Tenant Create"},  # not a valid action name
        {"outcome": "MAYBE"},
        {"limit": 101},
    ],
)
async def test_invalid_searches(
    admin_api: AdminApi, pa: dict[str, str], params: dict[str, Any]
) -> None:
    response = await admin_api.client.get(AUDIT, params=params, headers=pa)
    assert response.status_code == 422, response.text


async def test_bad_cursor(admin_api: AdminApi, pa: dict[str, str]) -> None:
    response = await admin_api.client.get(AUDIT, params={"cursor": "garbage"}, headers=pa)
    assert response.status_code == 400


async def test_database_guard_refuses_a_non_admin_even_when_called_directly(
    database: Database, superuser: psycopg.Connection[Any]
) -> None:
    # Defence in depth: the function itself rejects an actor without an active
    # platform-admin assignment, whatever code path calls it.
    principal = uuid4()
    superuser.execute("INSERT INTO central_iam.principals (id) VALUES (%s)", (principal,))
    now = datetime.now(UTC)
    criteria = service.AuditFilter(start=now - timedelta(hours=1), end=now)
    with pytest.raises(ApiError) as caught:
        async with database.platform_transaction(principal) as conn:
            await service.search(conn, criteria, limit=10, cursor=None)
    assert caught.value.status == 403
