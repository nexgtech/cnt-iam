"""Tenant registry, domains and policies (``/iam/api/v1/admin/tenants``).

Platform administrators are authorized across all tenants (ADR-029), so the
``{tenant_id}`` in the path selects the target tenant; it is not evidence of
authority. Each request still runs in a transaction scoped to exactly that
tenant, so RLS confines every read and write to it.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, Query, Request, Response, status

from app.api.admin.common import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    AuditMeta,
    Page,
    audit,
    audit_rejection,
    not_found,
    require_if_match,
    set_etag,
    snapshot,
)
from app.core.database import Connection, Database
from app.core.errors import ApiError
from app.domains.tenants import service
from app.domains.tenants.dns import DnsLookupError, TxtResolver, challenge_record
from app.domains.tenants.models import (
    ACCESS_ENDING_STATUSES,
    Domain,
    DomainCreate,
    DomainDisable,
    DomainVerify,
    Tenant,
    TenantCreate,
    TenantPolicy,
    TenantPolicyConfig,
    TenantStatus,
    TenantStatusChange,
    TenantStatusResult,
    TenantUpdate,
)
from app.security.admin import AdminAuthorizer, AdminPrincipal, Capability, require_admin

router = APIRouter(prefix="/tenants", tags=["admin: tenants"])

ReadAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.TENANT_READ))]
WriteAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.TENANT_WRITE))]
HighImpactWriteAdmin = Annotated[
    AdminPrincipal, Depends(require_admin(Capability.TENANT_WRITE, high_impact=True))
]


def _db(request: Request) -> Database:
    database: Database = request.app.state.database
    return database


@asynccontextmanager
async def _tenant_scope(
    request: Request, tenant_id: UUID, admin: AdminPrincipal
) -> AsyncIterator[Connection]:
    """Transaction scoped to one tenant, with the admin as actor. Unknown tenant -> 404."""
    try:
        async with _db(request).tenant_transaction(tenant_id, admin.principal_id) as conn:
            yield conn
    except psycopg.errors.NoDataFound:
        raise not_found("tenant") from None


async def _audited_rejection(
    request: Request,
    admin: AdminPrincipal,
    exc: ApiError,
    *,
    tenant_id: UUID | None,
    action: str,
    resource_type: str,
    resource_id: UUID,
) -> None:
    # Business-rule rejections (409) are recorded; validation and auth errors are not.
    if exc.status == status.HTTP_409_CONFLICT:
        await audit_rejection(
            _db(request),
            admin,
            AuditMeta.from_request(request),
            tenant_id=tenant_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            reason=exc.code,
        )


# ---------------------------------------------------------------- tenants


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_tenant(
    request: Request, response: Response, body: TenantCreate, admin: WriteAdmin
) -> Tenant:
    """Create a tenant in ``PROVISIONING``. Duplicate keys return 409."""
    meta = AuditMeta.from_request(request)
    async with _db(request).platform_transaction(admin.principal_id) as conn:
        row = await service.create_tenant(conn, body)
        # Audit in the new tenant's context so the event carries its tenant_id.
        await conn.execute(
            "SELECT central_iam.set_request_context(%s, %s)", (row["id"], admin.principal_id)
        )
        await audit(
            conn,
            meta,
            action="tenant.create",
            resource_type="tenant",
            resource_id=row["id"],
            after=snapshot(row, service.TENANT_AUDIT_FIELDS),
        )
    response.headers["Location"] = f"{request.url.path}/{row['id']}"
    set_etag(response, row["version"])
    return Tenant.model_validate(row)


@router.get("")
async def list_tenants(
    request: Request,
    admin: ReadAdmin,
    tenant_status: Annotated[TenantStatus | None, Query(alias="status")] = None,
    key_prefix: Annotated[str | None, Query(max_length=100, pattern=r"^[a-z0-9-]+$")] = None,
    sort: Literal["tenant_key", "created_at", "name"] = "tenant_key",
    order: Literal["asc", "desc"] = "asc",
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> Page[Tenant]:
    """List tenants, keyset-paginated over an allowlisted sort column."""
    async with _db(request).platform_transaction(admin.principal_id) as conn:
        rows, next_cursor = await service.list_tenants(
            conn,
            status=tenant_status,
            key_prefix=key_prefix,
            sort=sort,
            order=order,
            limit=limit,
            cursor=cursor,
        )
    return Page[Tenant](items=[Tenant.model_validate(r) for r in rows], next_cursor=next_cursor)


@router.get("/{tenant_id}")
async def get_tenant(
    request: Request, response: Response, tenant_id: UUID, admin: ReadAdmin
) -> Tenant:
    """Fetch one tenant (with its ETag)."""
    async with _db(request).platform_transaction(admin.principal_id) as conn:
        row = await service.get_tenant(conn, tenant_id)
    if row is None:
        raise not_found("tenant")
    set_etag(response, row["version"])
    return Tenant.model_validate(row)


@router.patch("/{tenant_id}")
async def update_tenant(
    request: Request, response: Response, tenant_id: UUID, body: TenantUpdate, admin: WriteAdmin
) -> Tenant:
    """Rename a tenant. Requires ``If-Match``."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    async with _tenant_scope(request, tenant_id, admin) as conn:
        before, after = await service.update_tenant(conn, tenant_id, expected, body)
        await audit(
            conn,
            meta,
            action="tenant.update",
            resource_type="tenant",
            resource_id=tenant_id,
            before=snapshot(before, service.TENANT_AUDIT_FIELDS),
            after=snapshot(after, service.TENANT_AUDIT_FIELDS),
        )
    set_etag(response, after["version"])
    return Tenant.model_validate(after)


@router.post("/{tenant_id}/status")
async def change_tenant_status(
    request: Request,
    response: Response,
    tenant_id: UUID,
    body: TenantStatusChange,
    admin: WriteAdmin,
) -> TenantStatusResult:
    """Move a tenant through its lifecycle. Requires ``If-Match``.

    Suspending or retiring is high-impact (recent authentication required) and
    revokes every session and refresh-token family in the tenant.
    """
    if body.status in ACCESS_ENDING_STATUSES:
        authorizer: AdminAuthorizer = request.app.state.admin_authorizer
        authorizer.require_recent_authentication(admin)
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with _tenant_scope(request, tenant_id, admin) as conn:
            before, after, counts = await service.change_tenant_status(
                conn, tenant_id, expected, body
            )
            await audit(
                conn,
                meta,
                action="tenant.status_change",
                resource_type="tenant",
                resource_id=tenant_id,
                before=snapshot(before, service.TENANT_AUDIT_FIELDS),
                after=snapshot(after, service.TENANT_AUDIT_FIELDS),
                metadata={
                    "reason": body.reason,
                    "revoked_sso_sessions": counts.sso_sessions,
                    "revoked_refresh_token_families": counts.refresh_token_families,
                    "queued_logout_notifications": counts.logout_notifications,
                },
            )
    except ApiError as exc:
        await _audited_rejection(
            request,
            admin,
            exc,
            tenant_id=tenant_id,
            action="tenant.status_change",
            resource_type="tenant",
            resource_id=tenant_id,
        )
        raise
    set_etag(response, after["version"])
    return TenantStatusResult(
        tenant=Tenant.model_validate(after),
        revoked_sso_sessions=counts.sso_sessions,
        revoked_refresh_token_families=counts.refresh_token_families,
        queued_logout_notifications=counts.logout_notifications,
    )


# ---------------------------------------------------------------- domains


@router.post("/{tenant_id}/domains", status_code=status.HTTP_201_CREATED)
async def add_domain(
    request: Request, response: Response, tenant_id: UUID, body: DomainCreate, admin: WriteAdmin
) -> Domain:
    """Register a domain (``PENDING``). Publish the returned TXT record, then verify."""
    meta = AuditMeta.from_request(request)
    try:
        async with _tenant_scope(request, tenant_id, admin) as conn:
            row = await service.add_domain(conn, tenant_id, body)
            await audit(
                conn,
                meta,
                action="tenant_domain.create",
                resource_type="tenant_domain",
                resource_id=row["id"],
                after=snapshot(row, service.DOMAIN_AUDIT_FIELDS),
            )
    except ApiError as exc:
        await _audited_rejection(
            request,
            admin,
            exc,
            tenant_id=tenant_id,
            action="tenant_domain.create",
            resource_type="tenant",
            resource_id=tenant_id,
        )
        raise
    response.headers["Location"] = f"{request.url.path}/{row['id']}"
    set_etag(response, row["version"])
    return Domain.model_validate(service.present_domain(row))


@router.get("/{tenant_id}/domains")
async def list_domains(request: Request, tenant_id: UUID, admin: ReadAdmin) -> list[Domain]:
    """All of the tenant's domains."""
    async with _tenant_scope(request, tenant_id, admin) as conn:
        rows = await service.list_domains(conn)
    return [Domain.model_validate(service.present_domain(r)) for r in rows]


@router.get("/{tenant_id}/domains/{domain_id}")
async def get_domain(
    request: Request, response: Response, tenant_id: UUID, domain_id: UUID, admin: ReadAdmin
) -> Domain:
    """One domain, including the TXT record to publish."""
    async with _tenant_scope(request, tenant_id, admin) as conn:
        row = await service.get_domain(conn, domain_id)
    if row is None:
        raise not_found("domain")
    set_etag(response, row["version"])
    return Domain.model_validate(service.present_domain(row))


@router.post("/{tenant_id}/domains/{domain_id}/verify")
async def verify_domain(
    request: Request,
    response: Response,
    tenant_id: UUID,
    domain_id: UUID,
    body: DomainVerify,
    admin: WriteAdmin,
) -> Domain:
    """Verify ownership: DNS TXT lookup, or a justified manual override (high-impact)."""
    meta = AuditMeta.from_request(request)
    challenge: str | None = None
    if body.method == "MANUAL":
        authorizer: AdminAuthorizer = request.app.state.admin_authorizer
        authorizer.require_recent_authentication(admin)
    else:
        async with _tenant_scope(request, tenant_id, admin) as conn:
            current = await service.get_domain(conn, domain_id)
        if current is None:
            raise not_found("domain")
        challenge = current["verification_challenge"]
        name, expected_value = challenge_record(current["domain"], challenge or "")
        resolver: TxtResolver = request.app.state.txt_resolver
        try:
            # Outside any transaction: never hold a DB connection across network I/O.
            records = await resolver.txt_records(name)
        except DnsLookupError:
            raise ApiError(
                503, "DNS_UNAVAILABLE", "DNS could not be queried; retry later."
            ) from None
        if expected_value not in records:
            exc = ApiError(
                409,
                "DOMAIN_VERIFICATION_FAILED",
                f"TXT record {name} with the expected value was not found.",
            )
            await _audited_rejection(
                request,
                admin,
                exc,
                tenant_id=tenant_id,
                action="tenant_domain.verify",
                resource_type="tenant_domain",
                resource_id=domain_id,
            )
            raise exc
    try:
        async with _tenant_scope(request, tenant_id, admin) as conn:
            before, after = await service.mark_domain_verified(
                conn, domain_id, method=body.method, challenge=challenge
            )
            await audit(
                conn,
                meta,
                action="tenant_domain.verify",
                resource_type="tenant_domain",
                resource_id=domain_id,
                before=snapshot(before, service.DOMAIN_AUDIT_FIELDS),
                after=snapshot(after, service.DOMAIN_AUDIT_FIELDS),
                metadata={
                    "method": body.method,
                    **({"justification": body.justification} if body.justification else {}),
                },
            )
    except ApiError as exc:
        await _audited_rejection(
            request,
            admin,
            exc,
            tenant_id=tenant_id,
            action="tenant_domain.verify",
            resource_type="tenant_domain",
            resource_id=domain_id,
        )
        raise
    set_etag(response, after["version"])
    return Domain.model_validate(service.present_domain(after))


@router.post("/{tenant_id}/domains/{domain_id}/disable")
async def disable_domain(
    request: Request,
    response: Response,
    tenant_id: UUID,
    domain_id: UUID,
    body: DomainDisable,
    admin: WriteAdmin,
) -> Domain:
    """Stop using a domain for home-realm discovery. Requires ``If-Match``."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    async with _tenant_scope(request, tenant_id, admin) as conn:
        before, after = await service.disable_domain(conn, domain_id, expected)
        await audit(
            conn,
            meta,
            action="tenant_domain.disable",
            resource_type="tenant_domain",
            resource_id=domain_id,
            before=snapshot(before, service.DOMAIN_AUDIT_FIELDS),
            after=snapshot(after, service.DOMAIN_AUDIT_FIELDS),
            metadata={"reason": body.reason},
        )
    set_etag(response, after["version"])
    return Domain.model_validate(service.present_domain(after))


# ---------------------------------------------------------------- policies


@router.get("/{tenant_id}/policies")
async def list_policies(request: Request, tenant_id: UUID, admin: ReadAdmin) -> list[TenantPolicy]:
    """All policy versions, newest first."""
    async with _tenant_scope(request, tenant_id, admin) as conn:
        rows = await service.list_policies(conn)
    return [TenantPolicy.model_validate(service.present_policy(r)) for r in rows]


@router.get("/{tenant_id}/policies/active")
async def get_active_policy(
    request: Request, response: Response, tenant_id: UUID, admin: ReadAdmin
) -> TenantPolicy:
    """The policy in force."""
    async with _tenant_scope(request, tenant_id, admin) as conn:
        row = await service.get_active_policy(conn)
    if row is None:
        raise not_found("policy")
    set_etag(response, row["version"])
    return TenantPolicy.model_validate(service.present_policy(row))


@router.post("/{tenant_id}/policies", status_code=status.HTTP_201_CREATED)
async def create_policy(
    request: Request,
    response: Response,
    tenant_id: UUID,
    body: TenantPolicyConfig,
    admin: WriteAdmin,
) -> TenantPolicy:
    """Add a new policy version as ``DRAFT``. Activate it separately."""
    meta = AuditMeta.from_request(request)
    async with _tenant_scope(request, tenant_id, admin) as conn:
        tenant = await service.get_tenant(conn, tenant_id)
        assert tenant is not None  # noqa: S101 - context set means the tenant exists
        row = await service.create_policy(conn, tenant, body)
        await audit(
            conn,
            meta,
            action="tenant_policy.create",
            resource_type="tenant_policy",
            resource_id=row["id"],
            after=snapshot(row, service.POLICY_AUDIT_FIELDS),
        )
    response.headers["Location"] = f"{request.url.path}/{row['policy_version']}"
    set_etag(response, row["version"])
    return TenantPolicy.model_validate(service.present_policy(row))


@router.post("/{tenant_id}/policies/{policy_version}/activate")
async def activate_policy(
    request: Request,
    response: Response,
    tenant_id: UUID,
    policy_version: int,
    admin: HighImpactWriteAdmin,
) -> TenantPolicy:
    """Put a policy version in force (high-impact). Requires ``If-Match``."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with _tenant_scope(request, tenant_id, admin) as conn:
            previous, after = await service.activate_policy(conn, policy_version, expected)
            await audit(
                conn,
                meta,
                action="tenant_policy.activate",
                resource_type="tenant_policy",
                resource_id=after["id"],
                before=snapshot(previous, service.POLICY_AUDIT_FIELDS),
                after=snapshot(after, service.POLICY_AUDIT_FIELDS),
            )
    except ApiError as exc:
        await _audited_rejection(
            request,
            admin,
            exc,
            tenant_id=tenant_id,
            action="tenant_policy.activate",
            resource_type="tenant",
            resource_id=tenant_id,
        )
        raise
    set_etag(response, after["version"])
    return TenantPolicy.model_validate(service.present_policy(after))
