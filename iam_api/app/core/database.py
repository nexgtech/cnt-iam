"""Async PostgreSQL access with transaction-local tenant context (DDD v3.0 §7).

All tenant-scoped SQL must run inside :meth:`Database.tenant_transaction`, which
opens a transaction and calls ``central_iam.set_request_context`` before
yielding the connection. Context is set with ``is_local = true``, so it ends
with the transaction and can never leak to the next user of a pooled
connection. Connections are in autocommit mode outside these blocks, so a
stray query outside a transaction runs with no tenant context and RLS returns
nothing (fail closed).
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Self
from uuid import UUID

import psycopg
from psycopg import AsyncConnection
from psycopg.rows import DictRow, dict_row
from psycopg_pool import AsyncConnectionPool, PoolTimeout

from app.core.config import PRIVILEGED_DB_ROLES, Settings

logger = logging.getLogger(__name__)

Connection = AsyncConnection[DictRow]


class UnsafeDatabaseRoleError(RuntimeError):
    """The configured database login could bypass row-level security."""


# Membership (direct or inherited) in a privileged role is unsafe even without
# INHERIT: the login could `SET ROLE` to it. In particular the tenant resolver
# carries BYPASSRLS, which applies as soon as a session switches to it.
# pg_has_role(name, oid, text) is strict, so roles missing from the catalog
# yield NULL and are skipped rather than raising.
_ROLE_CHECK_SQL = """
SELECT current_user AS role_name,
       r.rolsuper AS is_superuser,
       r.rolbypassrls AS bypasses_rls,
       ARRAY(
         SELECT p.name
           FROM unnest(%s::text[]) AS p(name)
          WHERE pg_has_role(current_user, to_regrole(p.name)::oid, 'MEMBER')
          ORDER BY p.name
       ) AS privileged_memberships
  FROM pg_roles r
 WHERE r.rolname = current_user
"""


async def _reset_connection(conn: AsyncConnection[Any]) -> None:
    # Defence in depth: clear any session-level settings before the
    # connection goes back to the pool.
    await conn.execute("RESET ALL")


class Database:
    """Connection pool plus the only sanctioned ways to run SQL."""

    def __init__(self, pool: AsyncConnectionPool[Connection]) -> None:
        self._pool = pool
        self._role_verified = False

    @classmethod
    def from_settings(cls, settings: Settings) -> Self:
        """Build an unopened pool from settings."""
        pool: AsyncConnectionPool[Connection] = AsyncConnectionPool(
            conninfo=settings.postgres_conninfo(),
            min_size=settings.db_pool_min_size,
            max_size=settings.db_pool_max_size,
            timeout=settings.db_connect_timeout_seconds,
            open=False,
            kwargs={"autocommit": True, "row_factory": dict_row},
            reset=_reset_connection,
            check=AsyncConnectionPool.check_connection,
            name="central-iam",
        )
        return cls(pool)

    async def open(self) -> None:
        """Open the pool without blocking startup on database availability."""
        await self._pool.open(wait=False)

    async def close(self) -> None:
        """Close all pooled connections."""
        await self._pool.close()

    async def verify_runtime_role(self) -> None:
        """Refuse to serve if the login could bypass tenant isolation.

        Unsafe means: superuser, ``BYPASSRLS``, or membership in any privileged
        Central IAM role (owner, migrator, tenant resolver, audit writer,
        partition manager).

        Raises:
            UnsafeDatabaseRoleError: If the role could bypass tenant isolation.
        """
        async with self._pool.connection() as conn:
            cur = await conn.execute(_ROLE_CHECK_SQL, (list(PRIVILEGED_DB_ROLES),))
            row = await cur.fetchone()
        if row is None:
            raise UnsafeDatabaseRoleError("current database role not found")
        reasons = [
            *(["superuser"] if row["is_superuser"] else []),
            *(["BYPASSRLS"] if row["bypasses_rls"] else []),
            *(f"member of {name}" for name in row["privileged_memberships"]),
        ]
        if reasons:
            raise UnsafeDatabaseRoleError(
                f"database role {row['role_name']!r} can bypass row-level security "
                f"({', '.join(reasons)}); connect as central_iam_runtime"
            )
        self._role_verified = True

    async def is_ready(self) -> bool:
        """Readiness: reachable, and running as a verified least-privilege role."""
        try:
            if not self._role_verified:
                await self.verify_runtime_role()
            async with self._pool.connection() as conn:
                await conn.execute("SELECT 1")
        except UnsafeDatabaseRoleError:
            logger.exception("database login can bypass row-level security; refusing traffic")
            return False
        except (psycopg.Error, PoolTimeout, OSError):
            logger.warning("database readiness check failed", exc_info=True)
            return False
        return True

    @asynccontextmanager
    async def tenant_transaction(
        self, tenant_id: UUID, actor_principal_id: UUID | None = None
    ) -> AsyncIterator[Connection]:
        """Run a transaction scoped to one tenant.

        ``tenant_id`` must come from trusted server-side state (an authenticated
        token, a resolved tenant or the bound authorization transaction), never
        directly from request input.

        Args:
            tenant_id: Trusted tenant identifier.
            actor_principal_id: Authenticated principal, required for mutations.

        Yields:
            A connection inside an open transaction with tenant context set.
        """
        async with self._pool.connection() as conn, conn.transaction():
            await conn.execute(
                "SELECT central_iam.set_request_context(%s, %s)",
                (tenant_id, actor_principal_id),
            )
            yield conn

    @asynccontextmanager
    async def platform_transaction(
        self, actor_principal_id: UUID | None = None
    ) -> AsyncIterator[Connection]:
        """Run a transaction on global (non-tenant) tables, such as the tenant registry.

        Tenant-scoped tables return no rows here, because no tenant context is set.

        Args:
            actor_principal_id: Authenticated principal, required for mutations.

        Yields:
            A connection inside an open transaction with only actor context set.
        """
        async with self._pool.connection() as conn, conn.transaction():
            await conn.execute(
                "SELECT central_iam.set_request_context(NULL, %s)", (actor_principal_id,)
            )
            yield conn
