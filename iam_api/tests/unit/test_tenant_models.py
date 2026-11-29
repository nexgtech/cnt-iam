"""Pure logic for step 3: cursors, ETags, validation models, DNS resolver errors."""

import base64
import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import dns.exception
import dns.resolver
import pytest
from pydantic import ValidationError
from starlette.requests import Request

from app.api.admin.common import require_if_match, snapshot
from app.core.errors import ApiError
from app.core.pagination import decode_cursor, encode_cursor
from app.domains.tenants.dns import DnsLookupError, DnsPythonTxtResolver, challenge_record
from app.domains.tenants.models import (
    TENANT_TRANSITIONS,
    DomainCreate,
    DomainVerify,
    TenantPolicyConfig,
    TenantStatus,
)


def test_cursor_round_trip_for_text_and_dates() -> None:
    row_id = uuid4()
    assert decode_cursor(encode_cursor("acme", row_id)) == ("acme", row_id)
    when = datetime(2026, 11, 29, 10, 0, tzinfo=UTC)
    assert decode_cursor(encode_cursor(when, row_id)) == (when.isoformat(), row_id)


def _b64(data: Any) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


@pytest.mark.parametrize(
    "cursor",
    [
        "%%%",
        _b64(["v", "id"]),
        _b64({"v": "a"}),
        _b64({"v": "a", "id": "not-a-uuid"}),
        _b64({"v": True, "id": str(uuid4())}),
        _b64({"v": {"nested": 1}, "id": str(uuid4())}),
        _b64({"v": "a", "id": str(uuid4()), "extra": 1}),
    ],
)
def test_malformed_cursors_are_rejected(cursor: str) -> None:
    with pytest.raises(ApiError) as caught:
        decode_cursor(cursor)
    assert caught.value.status == 400
    assert caught.value.code == "INVALID_CURSOR"


def _request(headers: dict[str, str]) -> Request:
    scope = {
        "type": "http",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    }
    return Request(scope)


@pytest.mark.parametrize(("header", "version"), [('"3"', 3), ('W/"12"', 12), ("7", 7)])
def test_if_match_parsing(header: str, version: int) -> None:
    assert require_if_match(_request({"If-Match": header})) == version


def test_if_match_missing_and_malformed() -> None:
    with pytest.raises(ApiError) as missing:
        require_if_match(_request({}))
    assert missing.value.status == 428
    with pytest.raises(ApiError) as bad:
        require_if_match(_request({"If-Match": '"abc"'}))
    assert bad.value.status == 400


def test_snapshot_is_allowlisted_and_json_safe() -> None:
    row_id = uuid4()
    row = {"id": row_id, "name": "x", "secret": "nope", "at": datetime(2026, 1, 1, tzinfo=UTC)}
    assert snapshot(row, ("id", "name", "at")) == {
        "id": str(row_id),
        "name": "x",
        "at": "2026-01-01T00:00:00+00:00",
    }
    assert snapshot(None, ("id",)) is None


def test_transitions_end_in_retired() -> None:
    assert TENANT_TRANSITIONS[TenantStatus.RETIRED] == frozenset()
    assert TenantStatus.RETIRED in TENANT_TRANSITIONS[TenantStatus.RETIRING]
    for source, targets in TENANT_TRANSITIONS.items():
        assert source not in targets


@pytest.mark.parametrize("value", ["Example.COM.", " sub.example.co.uk "])
def test_domain_normalisation(value: str) -> None:
    assert DomainCreate(domain=value).domain in {"example.com", "sub.example.co.uk"}


def test_manual_verification_requires_justification() -> None:
    with pytest.raises(ValidationError):
        DomainVerify(method="MANUAL")
    assert DomainVerify(method="MANUAL", justification="ticket CHG-1").method == "MANUAL"


def test_policy_defaults_are_safe() -> None:
    config = TenantPolicyConfig()
    assert config.membership_mode.value == "PREPROVISIONED"
    assert config.allow_guest_users is False
    assert config.minimum_assurance.value == "MFA"


def test_refresh_idle_cannot_exceed_sso_absolute() -> None:
    with pytest.raises(ValidationError, match="refresh_idle_seconds"):
        TenantPolicyConfig(
            sso_absolute_seconds=900, sso_idle_seconds=300, refresh_idle_seconds=3600
        )


def test_challenge_record() -> None:
    assert challenge_record("example.com", "abc") == (
        "_central-iam-challenge.example.com",
        "central-iam-verification=abc",
    )


class _FakeAnswer:
    def __init__(self, *values: bytes) -> None:
        self._records = [type("R", (), {"strings": [v]})() for v in values]

    def __iter__(self) -> Any:
        return iter(self._records)


async def test_dns_resolver_maps_results(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = DnsPythonTxtResolver(lifetime_seconds=0.1)

    async def answer(*_: object) -> _FakeAnswer:
        return _FakeAnswer(b"central-iam-verification=x", b"other")

    monkeypatch.setattr(resolver._resolver, "resolve", answer)
    assert await resolver.txt_records("n") == ["central-iam-verification=x", "other"]

    async def nxdomain(*_: object) -> None:
        raise dns.resolver.NXDOMAIN

    monkeypatch.setattr(resolver._resolver, "resolve", nxdomain)
    assert await resolver.txt_records("n") == []

    async def timeout(*_: object) -> None:
        raise dns.exception.Timeout

    monkeypatch.setattr(resolver._resolver, "resolve", timeout)
    with pytest.raises(DnsLookupError):
        await resolver.txt_records("n")
