"""Tenant grants: which application may call which API resource with which scopes
in a tenant (ADR-023, SDD §3.2 checks 8-10, DDD §6)."""

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.domains.catalog.models import ScopeValue

_STRICT = ConfigDict(extra="forbid", str_strip_whitespace=True)
Reason = Annotated[str, StringConstraints(min_length=3, max_length=255)]
ScopeList = Annotated[list[ScopeValue], Field(max_length=100)]


class GrantStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"


# Status changes through POST .../status. Approving a new or revoked grant is POST /grants.
GRANT_TRANSITIONS: dict[GrantStatus, frozenset[GrantStatus]] = {
    GrantStatus.PENDING: frozenset({GrantStatus.REVOKED}),
    GrantStatus.APPROVED: frozenset({GrantStatus.SUSPENDED, GrantStatus.REVOKED}),
    GrantStatus.SUSPENDED: frozenset({GrantStatus.APPROVED, GrantStatus.REVOKED}),
    GrantStatus.REVOKED: frozenset(),
}


def _unique(scopes: list[str]) -> None:
    if len(set(scopes)) != len(scopes):
        raise ValueError("scopes contains duplicates")


class GrantCreate(BaseModel):
    """Approve an application's use of a resource in the tenant, with these scopes."""

    model_config = _STRICT
    application_id: UUID
    resource_id: UUID
    scopes: ScopeList = []

    @model_validator(mode="after")
    def _check(self) -> Self:
        _unique(self.scopes)
        return self


class GrantScopesReplace(BaseModel):
    """The complete set of approved scopes; scopes left out are revoked."""

    model_config = _STRICT
    scopes: ScopeList

    @model_validator(mode="after")
    def _check(self) -> Self:
        _unique(self.scopes)
        return self


class GrantStatusChange(BaseModel):
    """Suspend, revoke or re-approve, with a reason."""

    model_config = _STRICT
    status: GrantStatus
    reason: Reason


class GrantedScope(BaseModel):
    """One scope of a grant, and whether it is usable now."""

    scope_id: UUID
    scope_value: str
    status: str
    scope_status: str
    effective: bool


class Grant(BaseModel):
    """A tenant's grant of one resource to one application.

    ``effective`` is what token issuance will see: the tenant is ACTIVE, the grant
    is APPROVED, the application and resource are ACTIVE, and the tenant access is
    ACTIVE and unexpired. ``not_effective_because`` says what is missing.
    """

    id: UUID
    tenant_id: UUID
    application_id: UUID
    client_id: str
    application_name: str
    resource_id: UUID
    resource_key: str
    audience: str
    status: GrantStatus
    approved_by: UUID | None
    approved_at: datetime | None
    revoked_at: datetime | None
    scopes: list[GrantedScope]
    effective: bool
    not_effective_because: list[str]
    created_at: datetime
    updated_at: datetime
    version: int
