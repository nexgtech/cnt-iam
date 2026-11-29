"""Platform-admin assignment requests and responses (ADR-029, SDD §13.3)."""

from datetime import UTC, datetime
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, StringConstraints, model_validator

_STRICT = ConfigDict(extra="forbid", str_strip_whitespace=True)
Reason = Annotated[str, StringConstraints(min_length=3, max_length=255)]
AdminRoleName = Literal["PLATFORM_ADMIN", "SECURITY_ADMIN", "AUDITOR"]


class AssignmentProposal(BaseModel):
    """Propose a role for a platform-tenant member. It needs a SECURITY_ADMIN's approval."""

    model_config = _STRICT
    principal_id: UUID
    admin_role: AdminRoleName
    expires_at: AwareDatetime | None = None
    reason: Reason

    @model_validator(mode="after")
    def _future(self) -> Self:
        if self.expires_at is not None and self.expires_at <= datetime.now(UTC):
            raise ValueError("expires_at must be in the future")
        return self


class AssignmentDecision(BaseModel):
    """Approve, reject or revoke, with a reason for the audit trail."""

    model_config = _STRICT
    reason: Reason


class AdminAssignment(BaseModel):
    """A platform-admin assignment and who it is for.

    ``status`` is effective: an ACTIVE assignment past ``expires_at`` reads EXPIRED.
    """

    id: UUID
    principal_id: UUID
    display_name: str | None
    email: str | None
    entra_oid: str | None
    admin_role: AdminRoleName
    assignment_source: Literal["ADMIN", "BOOTSTRAP"]
    status: Literal["PENDING", "ACTIVE", "EXPIRED", "REJECTED", "REVOKED"]
    granted_by: UUID | None
    granted_at: datetime
    approved_by: UUID | None
    approved_at: datetime | None
    expires_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime
    updated_at: datetime
    version: int
