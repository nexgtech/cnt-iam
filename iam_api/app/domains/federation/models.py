"""Request/response models for identity providers and memberships."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Self
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

_STRICT = ConfigDict(extra="forbid", str_strip_whitespace=True)

ENTRA_AUTHORITY = "https://login.microsoftonline.com/{tid}/v2.0"
# The Microsoft personal-accounts (MSA) directory. Central IAM federates work
# directories only; a "tenant" pointing here would admit any consumer account.
ENTRA_CONSUMERS_TENANT_ID = UUID("9188040d-6c67-4c5b-b112-36a304b66dad")

Reason = Annotated[str, StringConstraints(min_length=3, max_length=255)]
ContextId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9]{1,32}$")]
ClaimName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_.:-]{0,63}$")]
MAX_BULK_MEMBERSHIPS = 500


class AssuranceTarget(StrEnum):
    """Levels a Conditional Access authentication context may assert (ADR-022)."""

    MFA = "MFA"
    PHISHING_RESISTANT_MFA = "PHISHING_RESISTANT_MFA"


class IdpStatus(StrEnum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"
    RETIRED = "RETIRED"


IDP_TRANSITIONS: dict[IdpStatus, frozenset[IdpStatus]] = {
    IdpStatus.PENDING: frozenset({IdpStatus.ACTIVE, IdpStatus.RETIRED}),
    IdpStatus.ACTIVE: frozenset({IdpStatus.DISABLED, IdpStatus.RETIRED}),
    IdpStatus.DISABLED: frozenset({IdpStatus.ACTIVE, IdpStatus.RETIRED}),
    IdpStatus.RETIRED: frozenset(),
}


def entra_issuer(tid: UUID) -> str:
    """Exact tenant-specific Entra v2.0 issuer/authority (ADR-018)."""
    return ENTRA_AUTHORITY.format(tid=tid)


def _check_tid(value: UUID) -> UUID:
    if value == ENTRA_CONSUMERS_TENANT_ID:
        raise ValueError("the Microsoft consumer-accounts directory cannot be federated")
    return value


class AppOwnership(StrEnum):
    """Whose Entra app registration Central IAM signs in with (ADR-018, ADR-036)."""

    PLATFORM_APP = "PLATFORM_APP"  # the platform's multi-tenant app, consented per directory
    CUSTOMER_APP = "CUSTOMER_APP"  # a registration in the customer's own directory


class ClientAuthMethod(StrEnum):
    CLIENT_SECRET = "CLIENT_SECRET"  # noqa: S105 - an enum label, not a secret
    CERTIFICATE = "CERTIFICATE"


class CredentialStatus(StrEnum):
    """What Central IAM last observed about a customer app's credential (ADR-036)."""

    UNKNOWN = "UNKNOWN"  # not checked yet
    OK = "OK"
    EXPIRING = "EXPIRING"  # valid, but expires within 30 days
    EXPIRED = "EXPIRED"
    INVALID = "INVALID"  # Entra rejected it (wrong, deleted or revoked secret)
    ERROR = "ERROR"  # the check itself failed (Key Vault or Entra unreachable)


Thumbprint = Annotated[str, StringConstraints(to_upper=True, pattern=r"^[A-Fa-f0-9]{40}$")]
SecretRef = Annotated[str, StringConstraints(min_length=6, max_length=300)]


class IdentityProviderCreate(BaseModel):
    """Configure an Entra ID directory for a tenant. It starts in ``PENDING``.

    For ``CUSTOMER_APP`` supply the customer's app (client) ID and an Azure Key
    Vault reference to the secret, ``akv:<vault>/<secret>``: the secret's value is
    the client secret and its expiry date is the expiry (ADR-039). Never the
    secret itself.
    """

    model_config = _STRICT
    provider_name: Annotated[str, StringConstraints(min_length=1, max_length=255)]
    entra_tenant_id: UUID
    app_ownership: AppOwnership = AppOwnership.PLATFORM_APP
    entra_client_id: UUID | None = None
    client_auth_method: ClientAuthMethod | None = None
    client_secret_reference: SecretRef | None = None
    certificate_thumbprint: Thumbprint | None = None
    assurance_context_map: dict[ContextId, AssuranceTarget] = Field(default_factory=dict)
    allowed_claims: list[ClaimName] = Field(default_factory=list, max_length=50)

    @field_validator("entra_tenant_id")
    @classmethod
    def _valid_tid(cls, value: UUID) -> UUID:
        return _check_tid(value)

    @model_validator(mode="after")
    def _ownership_fields(self) -> Self:
        customer_fields = (
            self.entra_client_id,
            self.client_auth_method,
            self.client_secret_reference,
        )
        if self.app_ownership is AppOwnership.CUSTOMER_APP:
            if any(field is None for field in customer_fields):
                raise ValueError(
                    "CUSTOMER_APP requires entra_client_id, client_auth_method and "
                    "client_secret_reference"
                )
            certificate = self.client_auth_method is ClientAuthMethod.CERTIFICATE
            if certificate != (self.certificate_thumbprint is not None):
                raise ValueError(
                    "certificate_thumbprint is required for, and only for, CERTIFICATE"
                )
        elif any(field is not None for field in (*customer_fields, self.certificate_thumbprint)):
            raise ValueError("client credentials apply only to CUSTOMER_APP")
        return self


class IdentityProviderUpdate(BaseModel):
    """Change an IdP. ``entra_tenant_id`` may change only while no identities are linked."""

    model_config = _STRICT
    provider_name: Annotated[str, StringConstraints(min_length=1, max_length=255)] | None = None
    entra_tenant_id: UUID | None = None
    # CUSTOMER_APP only: e.g. after the client re-registers or moves the Key Vault secret.
    entra_client_id: UUID | None = None
    client_secret_reference: SecretRef | None = None
    certificate_thumbprint: Thumbprint | None = None
    assurance_context_map: dict[ContextId, AssuranceTarget] | None = None
    allowed_claims: Annotated[list[ClaimName], Field(max_length=50)] | None = None

    @field_validator("entra_tenant_id")
    @classmethod
    def _valid_tid(cls, value: UUID | None) -> UUID | None:
        return None if value is None else _check_tid(value)

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("provide at least one field to change")
        return self


class IdentityProviderStatusChange(BaseModel):
    """Lifecycle change. ``replace_active`` atomically swaps the tenant's active IdP:
    this one becomes ACTIVE and the current ACTIVE one DISABLED (its sessions revoked)."""

    model_config = _STRICT
    status: IdpStatus
    reason: Reason
    replace_active: bool = False

    @model_validator(mode="after")
    def _replace_only_when_activating(self) -> Self:
        if self.replace_active and self.status is not IdpStatus.ACTIVE:
            raise ValueError("replace_active is only valid when activating")
        return self


class IdentityProvider(BaseModel):
    id: UUID
    tenant_id: UUID
    provider_type: str
    provider_name: str
    entra_tenant_id: UUID
    issuer: str
    authority_url: str
    status: IdpStatus
    app_ownership: AppOwnership
    entra_client_id: UUID | None
    client_auth_method: ClientAuthMethod | None
    client_secret_reference: str | None
    certificate_thumbprint: str | None
    credential_status: CredentialStatus | None
    credential_expires_at: datetime | None
    credential_checked_at: datetime | None
    credential_check_code: str | None
    assurance_context_map: dict[str, str]
    allowed_claims: list[str]
    linked_identities: int
    created_at: datetime
    updated_at: datetime
    version: int


class IdentityProviderStatusResult(BaseModel):
    identity_provider: IdentityProvider
    revoked_sso_sessions: int
    queued_logout_notifications: int


# ---------------------------------------------------------------- memberships


class MembershipStatus(StrEnum):
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


MEMBERSHIP_TRANSITIONS: dict[MembershipStatus, frozenset[MembershipStatus]] = {
    MembershipStatus.ACTIVE: frozenset({MembershipStatus.SUSPENDED, MembershipStatus.REVOKED}),
    MembershipStatus.SUSPENDED: frozenset({MembershipStatus.ACTIVE, MembershipStatus.REVOKED}),
    MembershipStatus.EXPIRED: frozenset({MembershipStatus.ACTIVE, MembershipStatus.REVOKED}),
    MembershipStatus.REVOKED: frozenset(),
}


class MembershipType(StrEnum):
    STANDARD = "STANDARD"
    GUEST = "GUEST"


def _future(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        raise ValueError("expires_at must include a timezone")
    if value <= datetime.now(UTC):
        raise ValueError("expires_at must be in the future")
    return value


class MembershipCreate(BaseModel):
    """Pre-provision a user by Entra object ID (ADR-020, PREPROVISIONED mode)."""

    model_config = _STRICT
    oid: UUID
    # Defaults to the tenant's ACTIVE IdP. Name a PENDING one to provision users
    # ahead of a directory switch (see IdentityProviderStatusChange.replace_active).
    identity_provider_id: UUID | None = None
    membership_type: MembershipType = MembershipType.STANDARD
    display_name: Annotated[str, StringConstraints(min_length=1, max_length=255)] | None = None
    email: EmailStr | None = None
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def _expiry_in_future(cls, value: datetime | None) -> datetime | None:
        return _future(value)


class MembershipBulkCreate(BaseModel):
    """Pre-provision up to 500 users atomically: all are created or none."""

    model_config = _STRICT
    identity_provider_id: UUID | None = None
    items: Annotated[list[MembershipCreate], Field(min_length=1, max_length=MAX_BULK_MEMBERSHIPS)]

    @model_validator(mode="after")
    def _unique_oids(self) -> Self:
        seen: set[UUID] = set()
        duplicates: set[UUID] = set()
        for item in self.items:
            (duplicates if item.oid in seen else seen).add(item.oid)
        if duplicates:
            raise ValueError(f"duplicate oid in request: {', '.join(map(str, sorted(duplicates)))}")
        return self


class MembershipUpdate(BaseModel):
    """Change expiry or display attributes (identity attributes are display-only)."""

    model_config = _STRICT
    expires_at: datetime | None = None
    display_name: Annotated[str, StringConstraints(min_length=1, max_length=255)] | None = None
    email: EmailStr | None = None

    @field_validator("expires_at")
    @classmethod
    def _expiry_in_future(cls, value: datetime | None) -> datetime | None:
        return _future(value)

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("provide at least one field to change")
        return self


class MembershipStatusChange(BaseModel):
    model_config = _STRICT
    status: MembershipStatus
    reason: Reason

    @field_validator("status")
    @classmethod
    def _not_expired(cls, value: MembershipStatus) -> MembershipStatus:
        if value is MembershipStatus.EXPIRED:
            raise ValueError("EXPIRED is set by expiry, not by an administrator")
        return value


class Membership(BaseModel):
    id: UUID
    tenant_id: UUID
    principal_id: UUID
    principal_status: str
    membership_type: str
    source: str
    status: MembershipStatus
    oid: UUID | None
    identity_provider_id: UUID | None
    display_name: str | None
    email: str | None
    joined_at: datetime
    expires_at: datetime | None
    last_authenticated_at: datetime | None
    created_at: datetime
    updated_at: datetime
    version: int


class MembershipStatusResult(BaseModel):
    membership: Membership
    revoked_sso_sessions: int
    queued_logout_notifications: int


class MembershipBulkResult(BaseModel):
    created: int
    items: list[Membership]


class CredentialAttentionItem(BaseModel):
    """A customer-app identity provider whose credential needs attention."""

    tenant_id: UUID
    tenant_key: str
    identity_provider_id: UUID
    provider_name: str
    identity_provider_status: IdpStatus
    credential_status: CredentialStatus
    credential_expires_at: datetime | None
    credential_checked_at: datetime | None
    credential_check_code: str | None
