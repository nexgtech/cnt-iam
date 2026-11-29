"""Platform administration authorization (ADR-029, SDD §13.2-13.3).

Every admin request needs, in order:

1. A valid Central IAM access token for the admin audience (``<issuer>/api``).
2. The scope for the capability (``admin.read``, ``admin.write`` or ``audit.read``).
3. Assurance of at least ``MFA``; for high-impact operations an ``auth_time``
   within the last 15 minutes (step-up per RFC 9470 otherwise).
4. An online database check, on every request: the token's tenant is the
   platform tenant and is active, the principal is active, it holds an active
   platform-tenant membership, and it has an active, unexpired assignment of a
   role the capability permits. Tokens alone never authorize administration,
   so revoking an assignment takes effect on the next request.
5. The token's ``sid`` names an ACTIVE, unexpired SSO session of the same
   principal and membership (ADR-016, Blueprint Sprint 2). Signing out or
   revoking the session ends admin access on the next request, not at token
   expiry. A token without a live session gets 401, so the console signs in again.
"""

import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Any, Final
from uuid import UUID

from fastapi import Request, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg.types.json import Jsonb

from app.core.database import Database
from app.core.errors import ApiError
from app.core.rate_limit import RateLimiter, RateLimiterUnavailableError
from app.security.assurance import AssuranceLevel
from app.security.tokens import AccessTokenClaims, AccessTokenValidator, InvalidTokenError

logger = logging.getLogger(__name__)

PLATFORM_TENANT_KEY: Final = "platform"
HIGH_IMPACT_MAX_AGE_SECONDS: Final = 900
MIN_ADMIN_ASSURANCE: Final = AssuranceLevel.MFA


class AdminRole(StrEnum):
    """Fixed platform roles. There is deliberately no SUPER_ADMIN."""

    PLATFORM_ADMIN = "PLATFORM_ADMIN"
    SECURITY_ADMIN = "SECURITY_ADMIN"
    AUDITOR = "AUDITOR"


class Capability(StrEnum):
    """Administrative operations, grouped as in the SDD §13.3 role matrix."""

    SELF_READ = "self.read"
    TENANT_READ = "tenant.read"
    TENANT_WRITE = "tenant.write"
    APPLICATION_READ = "application.read"
    APPLICATION_WRITE = "application.write"
    IDP_READ = "idp.read"
    IDP_WRITE = "idp.write"
    SIGNING_KEY_READ = "signing_key.read"
    SIGNING_KEY_WRITE = "signing_key.write"
    SESSION_READ = "session.read"
    SESSION_REVOKE = "session.revoke"
    ADMIN_ASSIGNMENT_READ = "admin_assignment.read"
    ADMIN_ASSIGNMENT_PROPOSE = "admin_assignment.propose"
    ADMIN_ASSIGNMENT_APPROVE = "admin_assignment.approve"
    AUDIT_READ = "audit.read"


_ALL = frozenset(AdminRole)
_PA, _SA, _AU = AdminRole.PLATFORM_ADMIN, AdminRole.SECURITY_ADMIN, AdminRole.AUDITOR

# SDD §13.3. Keep this table and the SDD in step; tests assert it cell by cell.
ROLE_MATRIX: Final[dict[Capability, frozenset[AdminRole]]] = {
    Capability.SELF_READ: _ALL,
    Capability.TENANT_READ: _ALL,
    Capability.TENANT_WRITE: frozenset({_PA}),
    Capability.APPLICATION_READ: _ALL,
    Capability.APPLICATION_WRITE: frozenset({_PA}),
    Capability.IDP_READ: _ALL,
    Capability.IDP_WRITE: frozenset({_SA}),
    Capability.SIGNING_KEY_READ: frozenset({_SA, _AU}),
    Capability.SIGNING_KEY_WRITE: frozenset({_SA}),
    Capability.SESSION_READ: frozenset({_SA, _AU}),
    Capability.SESSION_REVOKE: frozenset({_SA}),
    Capability.ADMIN_ASSIGNMENT_READ: _ALL,
    Capability.ADMIN_ASSIGNMENT_PROPOSE: frozenset({_PA}),
    Capability.ADMIN_ASSIGNMENT_APPROVE: frozenset({_SA}),
    Capability.AUDIT_READ: _ALL,
}

_READ_SCOPES = frozenset({"admin.read", "admin.write"})
_WRITE_SCOPES = frozenset({"admin.write"})

# Any one of these scopes satisfies the capability.
REQUIRED_SCOPES: Final[dict[Capability, frozenset[str]]] = {
    Capability.SELF_READ: frozenset({"admin.read", "admin.write", "audit.read"}),
    Capability.AUDIT_READ: frozenset({"audit.read"}),
    **{
        cap: (_READ_SCOPES if cap.value.endswith(".read") else _WRITE_SCOPES)
        for cap in Capability
        if cap not in {Capability.SELF_READ, Capability.AUDIT_READ}
    },
}

# Always step-up for these, regardless of the endpoint's own flag (ADR-029).
HIGH_IMPACT_CAPABILITIES: Final = frozenset(
    {
        Capability.IDP_WRITE,
        Capability.SIGNING_KEY_WRITE,
        Capability.SESSION_REVOKE,
        Capability.ADMIN_ASSIGNMENT_PROPOSE,
        Capability.ADMIN_ASSIGNMENT_APPROVE,
    }
)


@dataclass(frozen=True, slots=True)
class AdminPrincipal:
    """An authenticated, authorized platform administrator for one request."""

    principal_id: UUID
    platform_tenant_id: UUID
    roles: frozenset[AdminRole]
    claims: AccessTokenClaims


_ACCESS_SQL = """
SELECT t.status AS tenant_status,
       p.status AS principal_status,
       p.principal_type,
       m.status AS membership_status,
       m.expires_at IS NOT NULL AND m.expires_at <= now() AS membership_expired,
       EXISTS (
         SELECT 1 FROM central_iam.sso_sessions s
          WHERE s.sid = %(sid)s AND s.principal_id = p.id AND s.membership_id = m.id
            AND s.status = 'ACTIVE' AND s.idle_expires_at > now()
            AND s.absolute_expires_at > now()
       ) AS session_active,
       ARRAY(
         SELECT a.admin_role::text
           FROM central_iam.platform_admin_assignments a
          WHERE a.principal_id = p.id
            AND a.status = 'ACTIVE'
            AND (a.expires_at IS NULL OR a.expires_at > now())
       ) AS roles
  FROM central_iam.tenants t
  JOIN central_iam.principals p ON p.id = %(principal)s
  LEFT JOIN central_iam.tenant_memberships m
         ON m.tenant_id = t.id AND m.principal_id = p.id
 WHERE t.id = %(tenant)s AND t.is_platform_tenant
"""


def _unauthenticated(error: str, description: str, **params: str) -> ApiError:
    challenge = ", ".join(
        [f'Bearer error="{error}"', f'error_description="{description}"']
        + [f'{name}="{value}"' for name, value in params.items()]
    )
    return ApiError(401, error.upper(), description, headers={"WWW-Authenticate": challenge})


def _forbidden() -> ApiError:
    # One message for every authorization failure: no hint whether the
    # principal, membership or role was the problem (account enumeration).
    return ApiError(403, "ADMIN_ACCESS_DENIED", "The requested operation is not permitted.")


class AdminAuthorizer:
    """Turns an ``Authorization`` header into an :class:`AdminPrincipal` or an error."""

    def __init__(
        self,
        *,
        database: Database,
        validator: AccessTokenValidator,
        allowed_client_ids: frozenset[str],
        clock: Callable[[], float] = time.time,
        rate_limiter: RateLimiter | None = None,
        client_rate_limit: int = 3000,
    ) -> None:
        if not allowed_client_ids:
            raise ValueError("at least one admin client_id must be allowed")
        self._database = database
        self._validator = validator
        self._allowed_client_ids = allowed_client_ids
        self._clock = clock
        self._rate_limiter = rate_limiter
        self._client_rate_limit = client_rate_limit
        self._platform_tenant_id: UUID | None = None

    async def authorize(
        self, authorization: list[str], capability: Capability, *, high_impact: bool = False
    ) -> AdminPrincipal:
        """Authenticate and authorize one request.

        Args:
            authorization: All ``Authorization`` header values on the request.
            capability: The operation being attempted.
            high_impact: The endpoint requires recent authentication.

        Raises:
            ApiError: 401 (missing/invalid token, step-up needed) or 403 (not permitted).
        """
        claims = await self._authenticate(authorization)
        await self._check_client_rate(claims)

        if not claims.scopes & REQUIRED_SCOPES[capability]:
            raise ApiError(
                403,
                "INSUFFICIENT_SCOPE",
                "The access token does not grant this operation.",
                headers={"WWW-Authenticate": 'Bearer error="insufficient_scope"'},
            )
        self._check_assurance(
            claims, high_impact=high_impact or capability in HIGH_IMPACT_CAPABILITIES
        )

        platform_tenant_id = await self._platform_tenant()
        # Only the admin console may wield admin-audience tokens (defence in
        # depth on top of issuance rules).
        if claims.client_id not in self._allowed_client_ids:
            await self._record_denial(claims, capability, "admin_client_not_allowed")
            raise _forbidden()
        if claims.tenant_id != platform_tenant_id:
            await self._record_denial(claims, capability, "not_platform_tenant")
            raise _forbidden()

        async with self._database.tenant_transaction(platform_tenant_id) as conn:
            cur = await conn.execute(
                _ACCESS_SQL,
                {
                    "principal": claims.subject,
                    "tenant": platform_tenant_id,
                    "sid": claims.session_id,
                },
            )
            row = await cur.fetchone()

        reason = _denial_reason(row)
        roles = (
            frozenset(AdminRole(r) for r in row["roles"]) if row and reason is None else frozenset()
        )
        if reason is None and not roles & ROLE_MATRIX[capability]:
            reason = "role_not_permitted"
        if reason is not None:
            await self._record_denial(claims, capability, reason)
            raise _forbidden()
        if not (row and row["session_active"]):
            # Signed out, revoked or expired: the token is no longer usable (ADR-016).
            await self._record_denial(claims, capability, "session_ended")
            raise _unauthenticated("invalid_token", "The session has ended")
        return AdminPrincipal(
            principal_id=claims.subject,
            platform_tenant_id=platform_tenant_id,
            roles=roles,
            claims=claims,
        )

    async def _authenticate(self, authorization: list[str]) -> AccessTokenClaims:
        if not authorization:
            raise ApiError(
                401,
                "AUTHENTICATION_REQUIRED",
                "Authentication is required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if len(authorization) != 1:
            raise _unauthenticated(
                "invalid_request", "Exactly one Authorization header is required"
            )
        scheme, _, token = authorization[0].partition(" ")
        if scheme.lower() != "bearer" or not token or " " in token.strip():
            raise _unauthenticated("invalid_request", "Use the Bearer authentication scheme")
        try:
            return await self._validator.validate(token.strip())
        except InvalidTokenError as exc:
            logger.info("admin token rejected", extra={"reason": str(exc)})
            raise _unauthenticated("invalid_token", "The access token is invalid") from None

    async def _check_client_rate(self, claims: AccessTokenClaims) -> None:
        """ADR-040: per admin client, after the token is validated. Fails open."""
        if self._rate_limiter is None:
            return
        try:
            decision = await self._rate_limiter.hit(
                "admin:client", claims.client_id, self._client_rate_limit
            )
        except RateLimiterUnavailableError as exc:
            reason = str(exc)
            decision = None
        if decision is None:
            logger.error(
                "rate limiter unavailable; admin request allowed", extra={"reason": reason}
            )
            return
        if not decision.allowed:
            logger.warning("rate limit exceeded", extra={"group": "admin", "limit_type": "client"})
            raise ApiError(
                429,
                "RATE_LIMITED",
                "Too many requests. Retry after the time given.",
                headers={"Retry-After": str(decision.retry_after)},
            )

    def require_recent_authentication(self, admin: AdminPrincipal) -> None:
        """Step-up check for operations that are high-impact only for some inputs
        (e.g. suspending a tenant, but not renaming it).

        Raises:
            ApiError: 401 ``insufficient_user_authentication`` with ``max_age``.
        """
        self._check_assurance(admin.claims, high_impact=True)

    def _check_assurance(self, claims: AccessTokenClaims, *, high_impact: bool) -> None:
        if claims.assurance < MIN_ADMIN_ASSURANCE:
            raise _unauthenticated(
                "insufficient_user_authentication",
                "Multi-factor authentication is required",
                acr_values=MIN_ADMIN_ASSURANCE.acr,
            )
        if high_impact:
            fresh = (
                claims.auth_time is not None
                and self._clock() - claims.auth_time <= HIGH_IMPACT_MAX_AGE_SECONDS
            )
            if not fresh:
                raise _unauthenticated(
                    "insufficient_user_authentication",
                    "Recent authentication is required",
                    max_age=str(HIGH_IMPACT_MAX_AGE_SECONDS),
                )

    async def _platform_tenant(self) -> UUID:
        # The platform tenant's id never changes, so cache it once found.
        if self._platform_tenant_id is None:
            async with self._database.platform_transaction() as conn:
                cur = await conn.execute(
                    "SELECT tenant_id FROM central_iam.resolve_tenant_by_key(%s)",
                    (PLATFORM_TENANT_KEY,),
                )
                row = await cur.fetchone()
            if row is None:
                logger.error("platform tenant missing; run the bootstrap job")
                raise _forbidden()
            self._platform_tenant_id = row["tenant_id"]
        return self._platform_tenant_id

    async def _record_denial(
        self, claims: AccessTokenClaims, capability: Capability, reason: str
    ) -> None:
        # Auth events need no actor context, so denials of unknown or inactive
        # principals are still recorded. A failure here must not mask the 403.
        try:
            tenant = self._platform_tenant_id
            async with (
                self._database.tenant_transaction(tenant)
                if tenant
                else self._database.platform_transaction()
            ) as conn:
                await conn.execute(
                    "SELECT central_iam.record_auth_event("
                    "p_event_type => %s, p_outcome => 'DENIED', p_failure_code => %s, "
                    "p_principal_id => %s, p_event_metadata => %s)",
                    (
                        "admin.access_denied",
                        reason,
                        claims.subject,
                        Jsonb({"capability": capability.value, "client_id": claims.client_id}),
                    ),
                )
        except Exception:
            logger.exception("failed to record admin access denial", extra={"reason": reason})


# Evaluated in order; the first failing check is the recorded reason.
_ACCESS_CHECKS: tuple[tuple[str, Callable[[dict[str, Any]], bool]], ...] = (
    ("platform_tenant_inactive", lambda r: r["tenant_status"] == "ACTIVE"),
    ("principal_inactive", lambda r: r["principal_status"] == "ACTIVE"),
    # Administrators are people (SDD §13.2); service principals never administer.
    ("principal_not_human", lambda r: r["principal_type"] == "HUMAN"),
    (
        "membership_inactive",
        lambda r: r["membership_status"] == "ACTIVE" and not r["membership_expired"],
    ),
    ("no_admin_role", lambda r: bool(r["roles"])),
)


def _denial_reason(row: object) -> str | None:
    if not isinstance(row, dict):
        return "platform_tenant_not_found"
    return next((reason for reason, ok in _ACCESS_CHECKS if not ok(row)), None)


_BEARER_SCHEME = HTTPBearer(
    auto_error=False,
    scheme_name="CentralIamAccessToken",
    description="Central IAM access token (RS256, typ at+jwt) for the admin audience.",
)


def require_admin(
    capability: Capability, *, high_impact: bool = False
) -> Callable[[Request], Awaitable[AdminPrincipal]]:
    """FastAPI dependency factory: ``Annotated[AdminPrincipal, Depends(require_admin(...))]``."""

    async def dependency(
        request: Request,
        _: Annotated[HTTPAuthorizationCredentials | None, Security(_BEARER_SCHEME)] = None,
    ) -> AdminPrincipal:
        # The Security() parameter only declares the scheme in OpenAPI (Swagger's
        # "Authorize" button). Parsing stays in AdminAuthorizer, which also rejects
        # duplicate Authorization headers.
        authorizer: AdminAuthorizer = request.app.state.admin_authorizer
        return await authorizer.authorize(
            request.headers.getlist("authorization"), capability, high_impact=high_impact
        )

    return dependency
