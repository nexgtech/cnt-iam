"""Audit search request and response models (ADR-037)."""

from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv6Address
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel

MAX_WINDOW = timedelta(days=93)  # mirrors the guard in search_audit_events (013)
DEFAULT_WINDOW = timedelta(hours=24)
Outcome = Literal["SUCCESS", "FAILURE", "DENIED"]


class AuditEvent(BaseModel):
    """One audit event. Before/after state was allowlisted and redacted when written."""

    occurred_at: datetime
    id: UUID
    tenant_id: UUID | None
    actor_principal_id: UUID | None
    actor_type: str
    actor_reference: str | None
    action: str
    resource_type: str
    resource_id: UUID | None
    outcome: Outcome
    correlation_id: UUID | None
    source_ip: IPv4Address | IPv6Address | None
    user_agent: str | None
    before_state: dict[str, Any] | None
    after_state: dict[str, Any] | None
    event_metadata: dict[str, Any]
