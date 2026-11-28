"""The full application against real dependencies, including startup and shutdown."""

import httpx
import pytest

from app.core.cache import Cache
from app.core.config import Settings
from app.main import create_app
from tests.conftest import make_settings
from tests.integration.conftest import PgInfo, integration_settings

pytestmark = pytest.mark.integration


async def test_ready_with_real_postgres_and_redis(runtime_settings: Settings) -> None:
    app = create_app(runtime_settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            live = await client.get("/iam/health/live")
            ready = await client.get("/iam/health/ready")
    assert live.status_code == 200
    assert ready.status_code == 200
    assert ready.json() == {"status": "ok"}


async def test_app_starts_when_database_is_down_but_is_not_ready(redis_url: str) -> None:
    from pydantic import SecretStr  # noqa: PLC0415

    settings = make_settings(redis_url=SecretStr(redis_url), db_connect_timeout_seconds=1.0)
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.get("/iam/health/live")).status_code == 200
            assert (await client.get("/iam/health/ready")).status_code == 503


async def test_app_refuses_to_start_with_bypassrls_login(
    pg: PgInfo, redis_url: str, superuser: object
) -> None:
    import psycopg  # noqa: PLC0415

    assert isinstance(superuser, psycopg.Connection)
    superuser.execute(
        "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'it_app_bypass') THEN "
        "CREATE ROLE it_app_bypass LOGIN PASSWORD 'bypass-test' BYPASSRLS; END IF; END $$"
    )
    superuser.execute("GRANT CONNECT ON DATABASE central_iam TO it_app_bypass")
    settings = integration_settings(
        pg, redis_url, postgres_user="it_app_bypass", postgres_password="bypass-test"
    )
    app = create_app(settings)
    from app.core.database import UnsafeDatabaseRoleError  # noqa: PLC0415

    with pytest.raises(UnsafeDatabaseRoleError):
        async with app.router.lifespan_context(app):
            pass


async def test_cache_ready_and_unreachable(redis_url: str) -> None:
    from pydantic import SecretStr  # noqa: PLC0415

    cache = Cache.from_settings(make_settings(redis_url=SecretStr(redis_url)))
    try:
        assert await cache.is_ready()
    finally:
        await cache.close()
    down = Cache.from_settings(make_settings())
    try:
        assert not await down.is_ready()
    finally:
        await down.close()
