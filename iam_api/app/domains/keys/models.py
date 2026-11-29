"""Signing-key lifecycle models (ADR-024, ADR-011).

Private keys live in Vault (transit); Central IAM stores only the reference and
the public JWK. The lifecycle is GENERATED -> PUBLISHED -> ACTIVE -> RETIRING ->
RETIRED, with COMPROMISED reachable from any open state.
"""

from datetime import datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StringConstraints

_STRICT = ConfigDict(extra="forbid", str_strip_whitespace=True)
Reason = Annotated[str, StringConstraints(min_length=3, max_length=255)]
VaultReference = Annotated[str, StringConstraints(pattern=r"^vault:[a-z0-9][a-z0-9/_.-]{0,250}$")]
KeyStatus = Literal["GENERATED", "PUBLISHED", "ACTIVE", "RETIRING", "RETIRED", "COMPROMISED"]

PUBLISH_LEAD = timedelta(hours=24)  # publish before first use (ADR-024, DDL check)
RETIRING_OVERLAP = timedelta(hours=24)  # token lifetime + JWKS cache + skew (ADR-024)
JWKS_MAX_AGE_SECONDS = 300  # ADR-024


class KeyRegistration(BaseModel):
    """Register a key created in Vault transit: its reference and public JWK only."""

    model_config = _STRICT
    key_reference: VaultReference
    public_jwk: dict[str, Any]
    reason: Reason


class KeyTransition(BaseModel):
    """Publish, activate or retire, with a reason for the audit trail."""

    model_config = _STRICT
    reason: Reason


class KeyCompromise(BaseModel):
    """Compromise response. ``revoke_sessions`` ends every SSO session in every tenant
    (incident runbook, ADR-024): only when the incident calls for it."""

    model_config = _STRICT
    reason: Reason
    revoke_sessions: bool = False


class SigningKey(BaseModel):
    """A signing key's metadata. Never includes private material."""

    id: UUID
    kid: str
    algorithm: str
    key_size: int
    key_reference: str
    public_key_thumbprint: str | None
    status: KeyStatus
    dev_key: bool
    published_at: datetime | None
    activated_at: datetime | None
    retired_at: datetime | None
    compromised_at: datetime | None
    created_at: datetime
    updated_at: datetime
    version: int


class CompromiseResult(BaseModel):
    """The compromised key and what was revoked."""

    key: SigningKey
    revoked_sso_sessions: int
    revoked_refresh_token_families: int
    queued_logout_notifications: int
