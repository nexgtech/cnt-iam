"""Platform administration API (``/iam/api/v1/admin``)."""

from fastapi import APIRouter

from app.api.admin import me, tenants

router = APIRouter(prefix="/iam/api/v1/admin")
router.include_router(me.router)
router.include_router(tenants.router)
