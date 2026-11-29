"""SSO freshness and lifetime rules (SDD §5.3, §7.3.1)."""

from typing import Any
from uuid import uuid4

import pytest

from app.domains.federation.entra import EntraIdentity
from app.protocol.sso import (
    AuthTimeSource,
    authentication_time,
    forces_reauthentication,
    lifetimes,
    satisfies_max_age,
)

NOW = 1_800_000_000


def identity(*, auth_time: int | None = None, issued_at: int = NOW) -> EntraIdentity:
    return EntraIdentity(
        issuer="https://login.microsoftonline.com/x/v2.0",
        tid=uuid4(),
        oid=uuid4(),
        sub="s",
        is_guest=False,
        name=None,
        preferred_username=None,
        email=None,
        roles=(),
        acrs=(),
        amr=(),
        auth_time=auth_time,
        issued_at=issued_at,
    )


def record(**values: Any) -> dict[str, Any]:
    return {"created_at": NOW - 30, "prompt": None, "max_age": None, **values}


def test_upstream_auth_time_claim_wins() -> None:
    assert authentication_time(identity(auth_time=NOW - 99), record(prompt="login"), NOW) == (
        NOW - 99,
        AuthTimeSource.UPSTREAM_CLAIM,
    )


@pytest.mark.parametrize("forced", [{"prompt": "login"}, {"max_age": 0}, {"max_age": 600}])
def test_forced_reauthentication_inside_the_transaction_is_fresh(forced: dict[str, Any]) -> None:
    assert forces_reauthentication(record(**forced))
    assert authentication_time(identity(), record(**forced), NOW) == (
        NOW,
        AuthTimeSource.FORCED_REAUTH,
    )


def test_a_token_issued_before_the_transaction_proves_nothing() -> None:
    old = identity(issued_at=NOW - 3600)
    assert authentication_time(old, record(prompt="login"), NOW) == (
        NOW - 3600,
        AuthTimeSource.TOKEN_ISSUED,
    )


def test_without_forcing_only_the_issue_time_is_known() -> None:
    assert not forces_reauthentication(record())
    assert authentication_time(identity(), record(), NOW)[1] is AuthTimeSource.TOKEN_ISSUED


@pytest.mark.parametrize(
    ("max_age", "age", "source", "ok"),
    [
        (None, 99999, AuthTimeSource.TOKEN_ISSUED, True),
        (600, 0, AuthTimeSource.TOKEN_ISSUED, False),
        (600, 600, AuthTimeSource.FORCED_REAUTH, True),
        (600, 661, AuthTimeSource.UPSTREAM_CLAIM, False),
        (0, 30, AuthTimeSource.FORCED_REAUTH, True),  # within clock skew
    ],
)
def test_max_age(max_age: int | None, age: int, source: AuthTimeSource, ok: bool) -> None:
    assert satisfies_max_age(max_age, NOW - age, source, NOW) is ok


def test_lifetimes_stay_within_platform_maximums() -> None:
    assert lifetimes({}) == (7200, 43200)
    assert lifetimes({"sso_idle_seconds": 1800, "sso_absolute_seconds": 3600}) == (1800, 3600)
    assert lifetimes({"sso_idle_seconds": 99999, "sso_absolute_seconds": 999999}) == (28800, 86400)
    assert lifetimes({"sso_idle_seconds": 7200, "sso_absolute_seconds": 900}) == (900, 900)
