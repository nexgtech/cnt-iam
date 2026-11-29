from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from app.domains.access.models import (
    ACCESS_ENDING_STATUSES,
    ACCESS_TRANSITIONS,
    AccessGrant,
    AccessStatus,
    AccessUpdate,
)


def iso(days: int) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat()


def test_grant_defaults_and_expiry() -> None:
    assert AccessGrant.model_validate({}).assignment_required is False
    assert AccessGrant.model_validate({"expires_at": iso(10)}).expires_at is not None
    with pytest.raises(ValidationError, match="future"):
        AccessGrant.model_validate({"expires_at": iso(-1)})
    with pytest.raises(ValidationError):
        AccessGrant.model_validate({"expires_at": "2030-01-01T00:00:00"})  # no timezone
    with pytest.raises(ValidationError, match="Extra"):
        AccessGrant.model_validate({"status": "ACTIVE"})


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ({}, "provide status"),
        ({"reason": "only a reason"}, "provide status"),
        ({"status": "SUSPENDED"}, "reason is required"),
        ({"status": None, "reason": "abc"}, "status cannot be null"),
        ({"assignment_required": None}, "cannot be null"),
        ({"expires_at": iso(-1)}, "future"),
    ],
)
def test_invalid_updates(body: dict[str, object], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        AccessUpdate.model_validate(body)


def test_clearing_expiry_is_explicit() -> None:
    update = AccessUpdate.model_validate({"expires_at": None})
    assert "expires_at" in update.model_fields_set and update.expires_at is None


def test_transitions() -> None:
    # Granting is PUT; PATCH can never make PENDING, EXPIRED or REVOKED active.
    for status in (AccessStatus.PENDING, AccessStatus.EXPIRED, AccessStatus.REVOKED):
        assert AccessStatus.ACTIVE not in ACCESS_TRANSITIONS[status]
    assert ACCESS_TRANSITIONS[AccessStatus.REVOKED] == frozenset()
    assert AccessStatus.ACTIVE in ACCESS_TRANSITIONS[AccessStatus.SUSPENDED]
    assert {AccessStatus.SUSPENDED, AccessStatus.REVOKED} == ACCESS_ENDING_STATUSES
