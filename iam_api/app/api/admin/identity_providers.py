"""Tenant identity providers (``/iam/api/v1/admin/tenants/{tenant_id}/identity-providers``).

Reads: any admin role (IDP_READ). Writes: SECURITY_ADMIN only, always
high-impact (IDP_WRITE): IdP trust decides who can sign in to a tenant.
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status

from app.api.admin.common import (
    AuditMeta,
    admin_db,
    audit,
    audit_conflict,
    not_found,
    require_if_match,
    set_etag,
    snapshot,
    tenant_scope,
)
from app.core.errors import ApiError
from app.domains.federation import service
from app.domains.federation.models import (
    CredentialAttentionItem,
    IdentityProvider,
    IdentityProviderCreate,
    IdentityProviderStatusChange,
    IdentityProviderStatusResult,
    IdentityProviderUpdate,
)
from app.domains.tenants.service import get_tenant
from app.security.admin import AdminPrincipal, Capability, require_admin

router = APIRouter(
    prefix="/tenants/{tenant_id}/identity-providers", tags=["admin: identity providers"]
)

ReadAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.IDP_READ))]
WriteAdmin = Annotated[AdminPrincipal, Depends(require_admin(Capability.IDP_WRITE))]
RESOURCE = "identity_provider"


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_identity_provider(
    request: Request,
    response: Response,
    tenant_id: UUID,
    body: IdentityProviderCreate,
    admin: WriteAdmin,
) -> IdentityProvider:
    """Configure an Entra directory for the tenant (``PENDING``)."""
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            row = await service.create_idp(
                conn,
                tenant_id,
                body,
                allow_env_references=request.app.state.settings.is_local,
            )
            await audit(
                conn,
                meta,
                action="identity_provider.create",
                resource_type=RESOURCE,
                resource_id=row["id"],
                after=snapshot(row, service.IDP_AUDIT_FIELDS),
            )
    except ApiError as exc:
        await audit_conflict(
            request,
            admin,
            exc,
            tenant_id=tenant_id,
            action="identity_provider.create",
            resource_type="tenant",
            resource_id=tenant_id,
        )
        raise
    response.headers["Location"] = f"{request.url.path}/{row['id']}"
    set_etag(response, row["version"])
    return IdentityProvider.model_validate(row)


@router.get("")
async def list_identity_providers(
    request: Request, tenant_id: UUID, admin: ReadAdmin
) -> list[IdentityProvider]:
    """The tenant's identity providers."""
    async with tenant_scope(request, tenant_id, admin) as conn:
        rows = await service.list_idps(conn)
    return [IdentityProvider.model_validate(r) for r in rows]


@router.get("/{idp_id}")
async def get_identity_provider(
    request: Request, response: Response, tenant_id: UUID, idp_id: UUID, admin: ReadAdmin
) -> IdentityProvider:
    """One identity provider."""
    async with tenant_scope(request, tenant_id, admin) as conn:
        row = await service.get_idp(conn, idp_id)
    if row is None:
        raise not_found(RESOURCE)
    set_etag(response, row["version"])
    return IdentityProvider.model_validate(row)


@router.patch("/{idp_id}")
async def update_identity_provider(
    request: Request,
    response: Response,
    tenant_id: UUID,
    idp_id: UUID,
    body: IdentityProviderUpdate,
    admin: WriteAdmin,
) -> IdentityProvider:
    """Change name, directory (only while unlinked), assurance mapping or claims."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            before, after = await service.update_idp(
                conn,
                idp_id,
                expected,
                body,
                allow_env_references=request.app.state.settings.is_local,
            )
            await audit(
                conn,
                meta,
                action="identity_provider.update",
                resource_type=RESOURCE,
                resource_id=idp_id,
                before=snapshot(before, service.IDP_AUDIT_FIELDS),
                after=snapshot(after, service.IDP_AUDIT_FIELDS),
            )
    except ApiError as exc:
        await audit_conflict(
            request,
            admin,
            exc,
            tenant_id=tenant_id,
            action="identity_provider.update",
            resource_type=RESOURCE,
            resource_id=idp_id,
        )
        raise
    set_etag(response, after["version"])
    return IdentityProvider.model_validate(after)


@router.post("/{idp_id}/status")
async def change_identity_provider_status(
    request: Request,
    response: Response,
    tenant_id: UUID,
    idp_id: UUID,
    body: IdentityProviderStatusChange,
    admin: WriteAdmin,
) -> IdentityProviderStatusResult:
    """Activate, disable or retire. Leaving ACTIVE revokes the IdP's sessions."""
    expected = require_if_match(request)
    meta = AuditMeta.from_request(request)
    try:
        async with tenant_scope(request, tenant_id, admin) as conn:
            tenant = await get_tenant(conn, tenant_id)
            assert tenant is not None  # noqa: S101 - tenant context exists
            before, after, counts = await service.change_idp_status(
                conn, tenant, idp_id, expected, body
            )
            await audit(
                conn,
                meta,
                action="identity_provider.status_change",
                resource_type=RESOURCE,
                resource_id=idp_id,
                before=snapshot(before, service.IDP_AUDIT_FIELDS),
                after=snapshot(after, service.IDP_AUDIT_FIELDS),
                metadata={
                    "reason": body.reason,
                    "replace_active": body.replace_active,
                    **counts.as_metadata(),
                },
            )
    except ApiError as exc:
        await audit_conflict(
            request,
            admin,
            exc,
            tenant_id=tenant_id,
            action="identity_provider.status_change",
            resource_type=RESOURCE,
            resource_id=idp_id,
        )
        raise
    set_etag(response, after["version"])
    return IdentityProviderStatusResult(
        identity_provider=IdentityProvider.model_validate(after),
        revoked_sso_sessions=counts.sso_sessions,
        queued_logout_notifications=counts.logout_notifications,
    )


# ---------------------------------------------------------------- credential health (ADR-036)
# For CUSTOMER_APP identity providers the client secret and its expiry live in
# Azure Key Vault, maintained by an administrator. Central IAM records what it
# observes (expiry read from Key Vault, health check against Entra: Sprint 2) and reports
# anything that could stop users signing in.

credentials_router = APIRouter(
    prefix="/identity-provider-credentials", tags=["admin: identity providers"]
)


@credentials_router.get("/attention")
async def credentials_needing_attention(
    request: Request,
    admin: ReadAdmin,
    within_days: Annotated[int, Query(ge=0, le=90)] = 30,
) -> list[CredentialAttentionItem]:
    """Customer-app IdPs in any tenant whose credential is unchecked, failing, expired,
    or expiring within ``within_days``: the list to act on before users are affected."""
    database = admin_db(request)
    async with database.platform_transaction(admin.principal_id) as conn:
        tenants = await (
            await conn.execute(
                "SELECT id FROM central_iam.tenants WHERE status <> 'RETIRED' ORDER BY id"
            )
        ).fetchall()
    items: list[CredentialAttentionItem] = []
    for tenant in tenants:  # RLS: each tenant is read in its own scoped transaction
        async with database.tenant_transaction(tenant["id"], admin.principal_id) as conn:
            rows = await service.credentials_needing_attention(conn, within_days)
        items.extend(CredentialAttentionItem.model_validate(r) for r in rows)
    return items
