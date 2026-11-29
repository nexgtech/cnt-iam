"""Request/response models for tenants, domains and policies.

Every request model forbids unknown fields, and every bound mirrors the DDL
check constraints, so invalid input is rejected with a 422 before any SQL runs.
"""

import re
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.security.admin import PLATFORM_TENANT_KEY

_STRICT = ConfigDict(extra="forbid", str_strip_whitespace=True)


class TenantStatus(StrEnum):
    PROVISIONING = "PROVISIONING"
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    RETIRING = "RETIRING"
    RETIRED = "RETIRED"


# Allowed lifecycle transitions (SDD §3.4, BRD FR-TEN-003).
TENANT_TRANSITIONS: dict[TenantStatus, frozenset[TenantStatus]] = {
    TenantStatus.PROVISIONING: frozenset({TenantStatus.ACTIVE, TenantStatus.RETIRING}),
    TenantStatus.ACTIVE: frozenset({TenantStatus.SUSPENDED, TenantStatus.RETIRING}),
    TenantStatus.SUSPENDED: frozenset({TenantStatus.ACTIVE, TenantStatus.RETIRING}),
    TenantStatus.RETIRING: frozenset({TenantStatus.RETIRED}),
    TenantStatus.RETIRED: frozenset(),
}
# Transitions that end access: high-impact (ADR-029) and revoke sessions.
ACCESS_ENDING_STATUSES = frozenset(
    {TenantStatus.SUSPENDED, TenantStatus.RETIRING, TenantStatus.RETIRED}
)

TenantKey = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{1,99}$")]
DisplayName = Annotated[str, StringConstraints(min_length=1, max_length=255)]
Reason = Annotated[str, StringConstraints(min_length=3, max_length=255)]


class TenantCreate(BaseModel):
    """Create a tenant. It starts in ``PROVISIONING``."""

    model_config = _STRICT
    tenant_key: TenantKey
    name: DisplayName

    @field_validator("tenant_key")
    @classmethod
    def _not_reserved(cls, value: str) -> str:
        if value == PLATFORM_TENANT_KEY:
            raise ValueError("'platform' is reserved for the platform tenant")
        return value


class TenantUpdate(BaseModel):
    """Mutable tenant attributes. The key is immutable (FR-TEN-001)."""

    model_config = _STRICT
    name: DisplayName


class TenantStatusChange(BaseModel):
    """A lifecycle transition, with a reason for the audit trail."""

    model_config = _STRICT
    status: TenantStatus
    reason: Reason


class Tenant(BaseModel):
    id: UUID
    tenant_key: str
    name: str
    status: TenantStatus
    is_platform_tenant: bool
    created_at: datetime
    updated_at: datetime
    version: int


class TenantStatusResult(BaseModel):
    tenant: Tenant
    revoked_sso_sessions: int
    revoked_refresh_token_families: int
    queued_logout_notifications: int


# ---------------------------------------------------------------- domains

_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN_RE = re.compile(rf"^(?=.{{4,253}}$){_LABEL}(\.{_LABEL})*\.[a-z]([a-z0-9-]*[a-z0-9])?$")


class DomainStatus(StrEnum):
    PENDING = "PENDING"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    DISABLED = "DISABLED"


class DomainCreate(BaseModel):
    """Register a domain for home-realm discovery. It must be verified before use."""

    model_config = _STRICT
    domain: Annotated[str, StringConstraints(to_lower=True, max_length=253)]

    @field_validator("domain")
    @classmethod
    def _valid_domain(cls, value: str) -> str:
        value = value.rstrip(".")
        if not _DOMAIN_RE.match(value):
            raise ValueError("must be a fully qualified DNS name such as example.com")
        return value


class DomainVerify(BaseModel):
    """Verify via DNS TXT (default) or, for local/exceptional use, manually."""

    model_config = _STRICT
    method: Literal["DNS_TXT", "MANUAL"] = "DNS_TXT"
    justification: Reason | None = None

    @model_validator(mode="after")
    def _manual_needs_justification(self) -> Self:
        if self.method == "MANUAL" and not self.justification:
            raise ValueError("manual verification requires a justification")
        return self


class DomainDisable(BaseModel):
    model_config = _STRICT
    reason: Reason


class Domain(BaseModel):
    id: UUID
    tenant_id: UUID
    domain: str
    verification_method: str
    verification_status: DomainStatus
    verified_at: datetime | None
    dns_record_name: str
    dns_record_value: str
    created_at: datetime
    updated_at: datetime
    version: int


# ---------------------------------------------------------------- policies


class MembershipMode(StrEnum):
    PREPROVISIONED = "PREPROVISIONED"
    JIT_APP_ROLE = "JIT_APP_ROLE"


class MinimumAssurance(StrEnum):
    SINGLE_FACTOR = "SINGLE_FACTOR"
    MFA = "MFA"
    PHISHING_RESISTANT_MFA = "PHISHING_RESISTANT_MFA"


class TenantPolicyConfig(BaseModel):
    """Tenant policy document (DDD §3.3). Bounds are the platform maximums (ADR-024)."""

    model_config = _STRICT
    membership_mode: MembershipMode = MembershipMode.PREPROVISIONED
    jit_required_app_role: (
        Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9._-]{0,119}$")] | None
    ) = None
    allow_guest_users: bool = False
    minimum_assurance: MinimumAssurance = MinimumAssurance.MFA
    sso_idle_seconds: Annotated[int, Field(ge=300, le=28800)] = 7200
    sso_absolute_seconds: Annotated[int, Field(ge=900, le=86400)] = 43200
    refresh_idle_seconds: Annotated[int, Field(ge=300, le=28800)] = 7200
    access_token_seconds: Annotated[int, Field(ge=60, le=900)] = 300
    upstream_logout: bool = False

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.sso_idle_seconds > self.sso_absolute_seconds:
            raise ValueError("sso_idle_seconds must not exceed sso_absolute_seconds")
        if self.refresh_idle_seconds > self.sso_absolute_seconds:
            raise ValueError("refresh_idle_seconds must not exceed sso_absolute_seconds")
        jit = self.membership_mode is MembershipMode.JIT_APP_ROLE
        if jit and not self.jit_required_app_role:
            raise ValueError("JIT_APP_ROLE requires jit_required_app_role")
        if not jit and self.jit_required_app_role is not None:
            raise ValueError("jit_required_app_role is only valid with JIT_APP_ROLE")
        return self


class PolicyStatus(StrEnum):
    DRAFT = "DRAFT"
    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"


class TenantPolicy(BaseModel):
    id: UUID
    tenant_id: UUID
    policy_version: int
    status: PolicyStatus
    effective_from: datetime | None
    config: TenantPolicyConfig
    created_at: datetime
    version: int
