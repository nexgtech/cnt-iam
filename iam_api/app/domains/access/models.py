"""Tenant application access and per-application user assignments (ADR-007, ADR-030).

A global application is usable in a tenant only through an ACTIVE, unexpired
``application_tenant_access`` row (SDD §3.2). With ``assignment_required`` the
tenant's members also need an ACTIVE assignment; this is an allowlist, not RBAC.
"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, StringConstraints, model_validator

_STRICT = ConfigDict(extra="forbid", str_strip_whitespace=True)
Reason = Annotated[str, StringConstraints(min_length=3, max_length=255)]


class AccessStatus(StrEnum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


# PATCH transitions. Granting (to ACTIVE from PENDING, EXPIRED or REVOKED) is PUT.
ACCESS_TRANSITIONS: dict[AccessStatus, frozenset[AccessStatus]] = {
    AccessStatus.PENDING: frozenset({AccessStatus.REVOKED}),
    AccessStatus.ACTIVE: frozenset({AccessStatus.SUSPENDED, AccessStatus.REVOKED}),
    AccessStatus.SUSPENDED: frozenset({AccessStatus.ACTIVE, AccessStatus.REVOKED}),
    AccessStatus.EXPIRED: frozenset({AccessStatus.REVOKED}),
    AccessStatus.REVOKED: frozenset(),
}

# Statuses that end access: high-impact, because they end the app's sessions in the tenant.
ACCESS_ENDING_STATUSES = frozenset({AccessStatus.SUSPENDED, AccessStatus.REVOKED})


def _future(value: datetime | None) -> datetime | None:
    if value is not None and value <= datetime.now(UTC):
        raise ValueError("expires_at must be in the future")
    return value


class AccessGrant(BaseModel):
    """Grant (or re-grant) a tenant access to an application."""

    model_config = _STRICT
    assignment_required: bool = False
    expires_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        _future(self.expires_at)
        return self


class AccessUpdate(BaseModel):
    """Change status (with a reason), the assignment requirement, or the expiry.

    ``"expires_at": null`` removes the expiry.
    """

    model_config = _STRICT
    status: AccessStatus | None = None
    reason: Reason | None = None
    assignment_required: bool | None = None
    expires_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if not self.model_fields_set - {"reason"}:
            raise ValueError("provide status, assignment_required or expires_at")
        if "status" in self.model_fields_set:
            if self.status is None:
                raise ValueError("status cannot be null")
            if self.reason is None:
                raise ValueError("a reason is required when changing status")
        if "assignment_required" in self.model_fields_set and self.assignment_required is None:
            raise ValueError("assignment_required cannot be null")
        _future(self.expires_at)
        return self


class TenantApplication(BaseModel):
    """A tenant's access to one application, with the application's summary."""

    id: UUID
    tenant_id: UUID
    application_id: UUID
    client_id: str
    application_name: str
    application_type: str
    application_status: str
    status: AccessStatus
    assignment_required: bool
    granted_at: datetime | None
    granted_by: UUID | None
    approved_by: UUID | None
    expires_at: datetime | None
    revoked_at: datetime | None
    revocation_reason: str | None
    created_at: datetime
    updated_at: datetime
    version: int


class TenantApplicationResult(BaseModel):
    """Access after a change, and the sessions it ended."""

    access: TenantApplication
    revoked_application_sessions: int
    queued_logout_notifications: int


class Assignment(BaseModel):
    """A member's assignment to an application in a tenant."""

    id: UUID
    tenant_id: UUID
    application_id: UUID
    membership_id: UUID
    status: str
    assigned_by: UUID | None
    revoked_at: datetime | None
    created_at: datetime
    updated_at: datetime
    version: int


class AssignmentResult(BaseModel):
    """An assignment after a change, and the sessions it ended."""

    assignment: Assignment
    revoked_application_sessions: int
    queued_logout_notifications: int
