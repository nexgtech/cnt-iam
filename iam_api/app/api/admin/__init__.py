"""Platform administration API (``/iam/api/v1/admin``)."""

from fastapi import APIRouter

from app.api.admin import (
    api_resources,
    applications,
    audit_events,
    grants,
    identity_providers,
    me,
    memberships,
    platform_admins,
    sessions,
    signing_keys,
    tenant_applications,
    tenants,
)

router = APIRouter(prefix="/iam/api/v1/admin")
router.include_router(me.router)
router.include_router(tenants.router)
router.include_router(identity_providers.router)
router.include_router(identity_providers.credentials_router)
router.include_router(memberships.router)
router.include_router(applications.router)
router.include_router(tenant_applications.router)
router.include_router(api_resources.router)
router.include_router(grants.router)
router.include_router(audit_events.router)
router.include_router(platform_admins.router)
router.include_router(signing_keys.router)
router.include_router(sessions.router)
