"""Application factory. Run with ``uvicorn app.main:create_app --factory``."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx
import psycopg
from fastapi import FastAPI
from psycopg_pool import PoolTimeout
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.api import admin, health, jwks, oidc
from app.core.cache import Cache
from app.core.config import Settings, get_settings
from app.core.database import Database
from app.core.errors import install_error_handlers
from app.core.key_vault import KeyVaultSecretStore, build_credential
from app.core.logging import configure_logging
from app.core.rate_limit import RateLimiter
from app.core.secret_resolver import SecretResolver
from app.domains.federation.entra import EntraDirectory, EntraTokenValidator
from app.domains.tenants.dns import DnsPythonTxtResolver
from app.middleware.body_limit import RequestBodyLimitMiddleware
from app.middleware.correlation import CorrelationIdMiddleware
from app.middleware.rate_limit import RateLimitMiddleware, RateLimits
from app.middleware.security_headers import SecurityHeadersMiddleware
from app.middleware.unhandled_errors import UnhandledErrorMiddleware
from app.protocol.transactions import TransactionStore
from app.security.admin import AdminAuthorizer
from app.security.keys import DatabaseKeyResolver
from app.security.tokens import AccessTokenValidator

logger = logging.getLogger(__name__)

DOCS_URL = "/iam/docs"
OPENAPI_URL = "/iam/openapi.json"


def create_app(
    settings: Settings | None = None,
    database: Database | None = None,
    cache: Cache | None = None,
) -> FastAPI:
    """Build the FastAPI application.

    Args:
        settings: Configuration; loaded from the environment when omitted.
        database: Pre-built database (tests); built from settings when omitted.
        cache: Pre-built cache (tests); built from settings when omitted.

    Returns:
        The configured application.
    """
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.environment.value)
    db = database or Database.from_settings(settings)
    redis_cache = cache or Cache.from_settings(settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        await db.open()
        try:
            # An unsafe role (superuser, BYPASSRLS, owner) aborts startup.
            # An unreachable database does not: readiness reports it instead.
            await db.verify_runtime_role()
        except (psycopg.OperationalError, PoolTimeout, OSError):
            logger.warning("database unavailable at startup; readiness will report it")
        except BaseException:
            await db.close()
            raise
        logger.info("central iam api started", extra={"environment": settings.environment.value})
        try:
            yield
        finally:
            await integrations.close()
            await redis_cache.close()
            await db.close()

    docs_enabled = settings.api_docs_enabled
    app = FastAPI(
        title="Central IAM API",
        version="0.1.0",
        docs_url=DOCS_URL if docs_enabled else None,
        openapi_url=OPENAPI_URL if docs_enabled else None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.database = db
    app.state.cache = redis_cache
    app.state.readiness_probes = (db, redis_cache)
    app.state.txt_resolver = DnsPythonTxtResolver()

    integrations = _Integrations.build(settings, redis_cache)
    integrations.attach(app)

    rate_limiter = RateLimiter(redis_cache.client)
    keys = DatabaseKeyResolver(db, trust_dev_keys=settings.trust_dev_signing_keys)
    app.state.key_resolver = keys
    app.state.admin_authorizer = AdminAuthorizer(
        database=db,
        validator=AccessTokenValidator(
            issuer=settings.iam_issuer, audience=settings.admin_api_audience, keys=keys
        ),
        allowed_client_ids=settings.admin_client_id_set,
        rate_limiter=rate_limiter,
        client_rate_limit=settings.rate_limit_admin_per_client,
    )

    install_error_handlers(app)
    app.include_router(health.router)
    app.include_router(jwks.router)
    app.include_router(oidc.router)
    app.include_router(admin.router)

    # Added innermost first; the last one added is the outermost.
    app.add_middleware(RequestBodyLimitMiddleware, max_bytes=settings.max_request_body_bytes)
    app.add_middleware(UnhandledErrorMiddleware)
    # Inside the proxy-header and correlation middleware: real client IP, and
    # 429 pages carry the correlation ID and security headers (ADR-040).
    app.add_middleware(
        RateLimitMiddleware,
        limiter=rate_limiter,
        limits=RateLimits(
            authorize_per_ip=settings.rate_limit_authorize_per_ip,
            authorize_per_client=settings.rate_limit_authorize_per_client,
            callback_per_ip=settings.rate_limit_callback_per_ip,
            admin_per_ip=settings.rate_limit_admin_per_ip,
        ),
    )
    app.add_middleware(
        SecurityHeadersMiddleware,
        hsts=not settings.is_local,
        docs_prefixes=(DOCS_URL, OPENAPI_URL) if docs_enabled else (),
    )
    app.add_middleware(CorrelationIdMiddleware)
    # Outermost: resolve the real client IP/scheme from trusted proxies only
    # (uvicorn's own proxy handling is disabled in the Dockerfile).
    app.add_middleware(ProxyHeadersMiddleware, trusted_hosts=settings.trusted_proxy_list)
    return app


@dataclass(frozen=True, slots=True)
class _Integrations:
    """Outbound clients: Entra (SDD §4.3), Key Vault (ADR-039), authorization transactions."""

    outbound_http: httpx.AsyncClient
    entra_directory: EntraDirectory
    secret_store: KeyVaultSecretStore | None
    transactions: TransactionStore

    @classmethod
    def build(cls, settings: Settings, redis_cache: Cache) -> "_Integrations":
        # Short timeouts, never follows redirects; EntraDirectory only ever calls the
        # Entra authority host (egress allowlist).
        http = httpx.AsyncClient(timeout=httpx.Timeout(5.0), follow_redirects=False)
        store = (
            KeyVaultSecretStore(settings, build_credential(settings))
            if settings.key_vault_name_set
            else None
        )
        return cls(http, EntraDirectory(http), store, TransactionStore(redis_cache.client))

    def attach(self, app: FastAPI) -> None:
        settings: Settings = app.state.settings
        app.state.entra_directory = self.entra_directory
        app.state.entra_validator = EntraTokenValidator(self.entra_directory)
        app.state.transactions = self.transactions
        app.state.outbound_http = self.outbound_http
        app.state.secret_resolver = SecretResolver(
            self.secret_store,
            allow_env=settings.is_local,
            cache_seconds=settings.secret_cache_seconds,
        )

    async def close(self) -> None:
        await self.outbound_http.aclose()
        if self.secret_store is not None:
            await self.secret_store.close()
