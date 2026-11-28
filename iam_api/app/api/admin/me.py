"""Who the authenticated administrator is, and what they may do."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.security.admin import ROLE_MATRIX, AdminPrincipal, Capability, require_admin

router = APIRouter(tags=["admin"])


class AdminSelf(BaseModel):
    """The calling administrator."""

    principal_id: UUID
    roles: list[str]
    capabilities: list[str]


@router.get("/me")
async def get_me(
    admin: Annotated[AdminPrincipal, Depends(require_admin(Capability.SELF_READ))],
) -> AdminSelf:
    """Return the caller's platform roles and the capabilities they grant."""
    return AdminSelf(
        principal_id=admin.principal_id,
        roles=sorted(admin.roles),
        capabilities=sorted(cap for cap, roles in ROLE_MATRIX.items() if roles & admin.roles),
    )
