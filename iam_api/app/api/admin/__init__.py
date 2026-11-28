"""Platform administration API (``/iam/api/v1/admin``)."""

from fastapi import APIRouter

from app.api.admin import me

router = APIRouter(prefix="/iam/api/v1/admin")
router.include_router(me.router)
