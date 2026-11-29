"""Global API resource and scope catalog (ADR-023, ADR-031).

An API resource is identified by its audience: the RFC 8707 resource indicator a
client sends and the single ``aud`` of every access token for it. Audience and
key are immutable once registered, because tokens and APIs depend on them.
"""

import re
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Self
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

_STRICT = ConfigDict(extra="forbid", str_strip_whitespace=True)

# Mirrors the 005 CHECK constraints.
ResourceKey = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{1,99}$")]
ScopeValue = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9:._-]{0,149}$")]
Name = Annotated[str, StringConstraints(min_length=1, max_length=255)]
Owner = Annotated[str, StringConstraints(min_length=1, max_length=255)]
Description = Annotated[str, StringConstraints(max_length=1000)]
Reason = Annotated[str, StringConstraints(min_length=3, max_length=255)]
MAX_SCOPES_PER_REQUEST = 100
MAX_AUDIENCE_LENGTH = 512  # DDL column size
_AUDIENCE = re.compile(r"^https://[^#*\s?]+$")
# OIDC protocol scopes are not API scopes (ADR-023); offline_access is unsupported (ADR-033).
RESERVED_SCOPES = frozenset({"openid", "profile", "email", "offline_access", "address", "phone"})


class CatalogStatus(StrEnum):
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"
    RETIRED = "RETIRED"


CATALOG_TRANSITIONS: dict[CatalogStatus, frozenset[CatalogStatus]] = {
    CatalogStatus.ACTIVE: frozenset({CatalogStatus.DISABLED, CatalogStatus.RETIRED}),
    CatalogStatus.DISABLED: frozenset({CatalogStatus.ACTIVE, CatalogStatus.RETIRED}),
    CatalogStatus.RETIRED: frozenset(),
}


def validate_audience(value: str) -> str:
    """RFC 8707 resource indicator: lowercase ``https://``, a host, no query or fragment.

    Raises:
        ValueError: With a message that never repeats the value.
    """
    if len(value) > MAX_AUDIENCE_LENGTH or not _AUDIENCE.match(value):
        raise ValueError(
            "audience must be an https:// URI of at most 512 characters, without a "
            "query, fragment, wildcard or whitespace"
        )
    parts = urlsplit(value)
    if not parts.hostname or "@" in parts.netloc:
        raise ValueError("audience must have a host and no user information")
    return value


def validate_scope_value(value: str) -> str:
    """Reject protocol scopes, which can't be API scopes."""
    if value in RESERVED_SCOPES:
        raise ValueError("OIDC protocol scopes cannot be registered as API scopes")
    return value


class ScopeCreate(BaseModel):
    """A scope of one API resource."""

    model_config = _STRICT
    scope_value: ScopeValue
    description: Description | None = None

    @field_validator("scope_value")
    @classmethod
    def _not_reserved(cls, value: str) -> str:
        return validate_scope_value(value)


class ResourceCreate(BaseModel):
    """Register a global API resource, optionally with its scopes."""

    model_config = _STRICT
    resource_key: ResourceKey
    name: Name
    audience: Annotated[str, Field(description="RFC 8707 resource indicator; immutable")]
    owner_reference: Owner
    scopes: Annotated[list[ScopeCreate], Field(max_length=MAX_SCOPES_PER_REQUEST)] = []

    @field_validator("audience")
    @classmethod
    def _audience(cls, value: str) -> str:
        return validate_audience(value)

    @model_validator(mode="after")
    def _unique_scopes(self) -> Self:
        values = [s.scope_value for s in self.scopes]
        if len(set(values)) != len(values):
            raise ValueError("scopes contains duplicates")
        return self


class ResourceUpdate(BaseModel):
    """Change name, owner or introspection client (``null`` removes it).

    Audience and resource key cannot change: register a new resource instead.
    """

    model_config = _STRICT
    name: Name | None = None
    owner_reference: Owner | None = None
    introspection_client_id: UUID | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("provide at least one field to change")
        for field in ("name", "owner_reference"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")
        return self


class StatusChange(BaseModel):
    """A lifecycle transition with a reason for the audit trail."""

    model_config = _STRICT
    status: CatalogStatus
    reason: Reason


class ScopeUpdate(BaseModel):
    """Change a scope's description or status (with a reason)."""

    model_config = _STRICT
    description: Description | None = None
    status: CatalogStatus | None = None
    reason: Reason | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if not self.model_fields_set - {"reason"}:
            raise ValueError("provide description or status")
        if "status" in self.model_fields_set:
            if self.status is None:
                raise ValueError("status cannot be null")
            if self.reason is None:
                raise ValueError("a reason is required when changing status")
        return self


class Scope(BaseModel):
    """A registered scope."""

    id: UUID
    resource_id: UUID
    scope_value: str
    description: str | None
    status: CatalogStatus
    created_at: datetime
    updated_at: datetime
    version: int


class Resource(BaseModel):
    """A registered API resource with its scopes."""

    id: UUID
    resource_key: str
    name: str
    audience: str
    owner_reference: str
    status: CatalogStatus
    introspection_client_id: UUID | None
    scopes: list[Scope]
    created_at: datetime
    updated_at: datetime
    version: int
