"""Signing-key management (``/iam/api/v1/admin/signing-keys``), step 10.

ADR-024. Reads: SECURITY_ADMIN and AUDITOR. Writes: SECURITY_ADMIN only, all
high-impact (SDD §13.3). Every transition is audited and also recorded in the
append-only ``key_rotation_events``.
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status

from app.api.admin.common import AuditMeta, admin_db, audit, audit_conflict, not_found, snapshot
from app.core.errors import ApiError
from app.domains.keys import service
from app.domains.keys.models import (
    CompromiseResult,
    KeyCompromise,
    KeyRegistration,
    KeyTransition,
    SigningKey,
)
from app.security.admin import AdminPrincipal, Capability, require_admin
from app.security.keys import DatabaseKeyResolver

router = APIRouter(prefix="/signing-keys", tags=["admin: signing keys"])

Reader = Annotated[AdminPrincipal, Depends(require_admin(Capability.SIGNING_KEY_READ))]
Writer = Annotated[AdminPrincipal, Depends(require_admin(Capability.SIGNING_KEY_WRITE))]
RESOURCE = "signing_key"


async def _rejected(
    request: Request, admin: AdminPrincipal, exc: ApiError, action: str, key_id: UUID
) -> None:
    await audit_conflict(
        request,
        admin,
        exc,
        tenant_id=None,
        action=action,
        resource_type=RESOURCE,
        resource_id=key_id,
    )


@router.get("")
async def list_signing_keys(request: Request, admin: Reader) -> list[SigningKey]:
    """All signing keys, newest first (metadata and public material only)."""
    async with admin_db(request).platform_transaction(admin.principal_id) as conn:
        rows = await service.list_keys(conn)
    return [SigningKey.model_validate(r) for r in rows]


@router.get("/{key_id}")
async def get_signing_key(request: Request, key_id: UUID, admin: Reader) -> SigningKey:
    """One signing key."""
    async with admin_db(request).platform_transaction(admin.principal_id) as conn:
        row = await service.get_key(conn, key_id)
    if row is None:
        raise not_found(RESOURCE)
    return SigningKey.model_validate(row)


@router.post("", status_code=status.HTTP_201_CREATED)
async def register_signing_key(
    request: Request, body: KeyRegistration, admin: Writer
) -> SigningKey:
    """Register an Azure Key Vault key version (``GENERATED``, not yet trusted).

    Send ``akv-key:<vault>/<key>/<version>`` and its **public** JWK: RSA of at
    least 3072 bits, RS256, with a ``kid`` (ADR-039).
    """
    meta = AuditMeta.from_request(request)
    async with admin_db(request).platform_transaction(admin.principal_id) as conn:
        row = await service.register(conn, body, admin.principal_id)
        await audit(
            conn,
            meta,
            action="signing_key.register",
            resource_type=RESOURCE,
            resource_id=row["id"],
            after=snapshot(row, service.KEY_AUDIT_FIELDS),
            metadata={"reason": body.reason},
        )
    return SigningKey.model_validate(row)


@router.post("/{key_id}/publish")
async def publish_signing_key(
    request: Request, key_id: UUID, body: KeyTransition, admin: Writer
) -> SigningKey:
    """Publish in JWKS (trusted for verification). It may sign 24 hours later."""
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            before, after = await service.publish(conn, key_id, admin.principal_id, body.reason)
            await audit(
                conn,
                meta,
                action="signing_key.publish",
                resource_type=RESOURCE,
                resource_id=key_id,
                before=snapshot(before, service.KEY_AUDIT_FIELDS),
                after=snapshot(after, service.KEY_AUDIT_FIELDS),
                metadata={"reason": body.reason},
            )
    except ApiError as exc:
        await _rejected(request, admin, exc, "signing_key.publish", key_id)
        raise
    return SigningKey.model_validate(after)


@router.post("/{key_id}/activate")
async def activate_signing_key(
    request: Request, key_id: UUID, body: KeyTransition, admin: Writer
) -> SigningKey:
    """Make this key the signing key (24 h after publishing). The previous active key
    becomes ``RETIRING``: still published, so tokens it signed stay verifiable."""
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            before, after, previous = await service.activate(
                conn,
                key_id,
                admin.principal_id,
                body.reason,
                allow_dev_keys=request.app.state.settings.trust_dev_signing_keys,
            )
            await audit(
                conn,
                meta,
                action="signing_key.activate",
                resource_type=RESOURCE,
                resource_id=key_id,
                before=snapshot(before, service.KEY_AUDIT_FIELDS),
                after=snapshot(after, service.KEY_AUDIT_FIELDS),
                metadata={
                    "reason": body.reason,
                    "previous_key": str(previous["id"]) if previous else None,
                },
            )
    except ApiError as exc:
        await _rejected(request, admin, exc, "signing_key.activate", key_id)
        raise
    return SigningKey.model_validate(after)


@router.post("/{key_id}/retire")
async def retire_signing_key(
    request: Request, key_id: UUID, body: KeyTransition, admin: Writer
) -> SigningKey:
    """Abandon an unused key, or retire a ``RETIRING`` key after 24 hours of overlap."""
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            before, after = await service.retire(conn, key_id, admin.principal_id, body.reason)
            await audit(
                conn,
                meta,
                action="signing_key.retire",
                resource_type=RESOURCE,
                resource_id=key_id,
                before=snapshot(before, service.KEY_AUDIT_FIELDS),
                after=snapshot(after, service.KEY_AUDIT_FIELDS),
                metadata={"reason": body.reason},
            )
    except ApiError as exc:
        await _rejected(request, admin, exc, "signing_key.retire", key_id)
        raise
    return SigningKey.model_validate(after)


@router.post("/{key_id}/compromise")
async def compromise_signing_key(
    request: Request, key_id: UUID, body: KeyCompromise, admin: Writer
) -> CompromiseResult:
    """Compromise response: the key is untrusted and leaves JWKS immediately.

    If it was the active key, nothing can sign until a published standby key is
    activated (ADR-024: stop signing immediately). ``revoke_sessions`` also ends
    every SSO session in every tenant.
    """
    meta = AuditMeta.from_request(request)
    try:
        async with admin_db(request).platform_transaction(admin.principal_id) as conn:
            before, after, counts = await service.compromise(
                conn,
                key_id,
                admin.principal_id,
                body.reason,
                revoke_all_sessions=body.revoke_sessions,
            )
            await audit(
                conn,
                meta,
                action="signing_key.compromise",
                resource_type=RESOURCE,
                resource_id=key_id,
                before=snapshot(before, service.KEY_AUDIT_FIELDS),
                after=snapshot(after, service.KEY_AUDIT_FIELDS),
                metadata={"reason": body.reason, **counts.as_metadata()},
            )
    except ApiError as exc:
        await _rejected(request, admin, exc, "signing_key.compromise", key_id)
        raise
    # Stop trusting it in this process now; other processes follow within the cache TTL.
    resolver: DatabaseKeyResolver = request.app.state.key_resolver
    resolver.invalidate()
    return CompromiseResult(
        key=SigningKey.model_validate(after),
        revoked_sso_sessions=counts.sso_sessions,
        revoked_refresh_token_families=counts.refresh_token_families,
        queued_logout_notifications=counts.logout_notifications,
    )
