"""Session search and revocation models (SDD §8.3, DDD §9).

Responses never include the SSO cookie digest or any token material.
"""

from datetime import datetime
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StringConstraints, model_validator

_STRICT = ConfigDict(extra="forbid", str_strip_whitespace=True)
Reason = Annotated[str, StringConstraints(min_length=3, max_length=100)]
SessionStatus = Literal["ACTIVE", "REVOKED", "EXPIRED"]


class SessionApplication(BaseModel):
    """An application signed in under the SSO session."""

    application_session_id: UUID
    application_id: UUID
    client_id: str
    application_name: str
    status: SessionStatus
    expires_at: datetime


class SsoSession(BaseModel):
    """A user's Central IAM SSO session in the tenant.

    ``status`` is effective: an ACTIVE session past its idle or absolute expiry
    reads EXPIRED.
    """

    id: UUID
    sid: str
    principal_id: UUID
    membership_id: UUID
    display_name: str | None
    email: str | None
    identity_provider_id: UUID
    status: SessionStatus
    assurance_level: str
    authenticated_at: datetime
    auth_time: datetime
    last_seen_at: datetime | None
    idle_expires_at: datetime
    absolute_expires_at: datetime
    revoked_at: datetime | None
    revocation_reason: str | None
    applications: list[SessionApplication]


class SessionRevoke(BaseModel):
    """What to revoke: one SSO session, all of one person's, or the whole tenant.

    Exactly one of ``sso_session_id``, ``principal_id`` or ``all_sessions: true``.
    """

    model_config = _STRICT
    sso_session_id: UUID | None = None
    principal_id: UUID | None = None
    all_sessions: bool = False
    reason: Reason

    @model_validator(mode="after")
    def _one_scope(self) -> Self:
        chosen = [self.sso_session_id is not None, self.principal_id is not None, self.all_sessions]
        if sum(chosen) != 1:
            raise ValueError("choose exactly one of sso_session_id, principal_id or all_sessions")
        return self

    @property
    def scope(self) -> Literal["session", "principal", "tenant"]:
        """Which kind of revocation this is."""
        if self.sso_session_id is not None:
            return "session"
        return "principal" if self.principal_id is not None else "tenant"


class SessionRevokeResult(BaseModel):
    """How much a revocation ended."""

    scope: Literal["session", "principal", "tenant"]
    revoked_sso_sessions: int
    revoked_refresh_token_families: int
    revoked_refresh_tokens: int
    queued_logout_notifications: int
