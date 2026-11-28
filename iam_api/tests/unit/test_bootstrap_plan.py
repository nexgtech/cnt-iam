"""Bootstrap plan validation (ADR-029): no database needed."""

import uuid

import pytest

from app.core.config import Environment
from app.ops.bootstrap import AdminSpec, BootstrapError, BootstrapPlan, _parse_contexts, main
from app.security.admin import AdminRole

TID = uuid.UUID("aaaaaaaa-0000-4000-8000-000000000001")
A = uuid.UUID("bbbbbbbb-0000-4000-8000-000000000001")
B = uuid.UUID("bbbbbbbb-0000-4000-8000-000000000002")


def plan(env: Environment, *admins: AdminSpec, **kw: object) -> BootstrapPlan:
    return BootstrapPlan(environment=env, entra_tenant_id=TID, admins=admins, release="r1", **kw)  # type: ignore[arg-type]


def spec(oid: uuid.UUID, *roles: AdminRole) -> AdminSpec:
    return AdminSpec(oid=oid, roles=frozenset(roles))


def test_parse_defaults_to_platform_and_security_admin() -> None:
    parsed = AdminSpec.parse(str(A))
    assert parsed.roles == {AdminRole.PLATFORM_ADMIN, AdminRole.SECURITY_ADMIN}
    assert parsed.display_name is None


def test_parse_roles_and_display_name() -> None:
    parsed = AdminSpec.parse(f"{A}:auditor, security_admin:Ada Lovelace")
    assert parsed.roles == {AdminRole.AUDITOR, AdminRole.SECURITY_ADMIN}
    assert parsed.display_name == "Ada Lovelace"


@pytest.mark.parametrize("value", ["not-a-uuid", f"{A}:SUPER_ADMIN", f"{A}:root"])
def test_parse_rejects_bad_values(value: str) -> None:
    with pytest.raises(BootstrapError):
        AdminSpec.parse(value)


def test_issuer_is_tenant_specific_entra_v2() -> None:
    assert plan(Environment.LOCAL, spec(A, AdminRole.PLATFORM_ADMIN)).issuer == (
        f"https://login.microsoftonline.com/{TID}/v2.0"
    )


def test_local_allows_a_single_admin() -> None:
    plan(Environment.LOCAL, spec(A, AdminRole.PLATFORM_ADMIN, AdminRole.SECURITY_ADMIN)).validate()


def test_at_least_one_admin() -> None:
    with pytest.raises(BootstrapError, match="at least one"):
        plan(Environment.LOCAL).validate()


def test_duplicate_admins_rejected() -> None:
    with pytest.raises(BootstrapError, match="only once"):
        plan(Environment.LOCAL, spec(A, AdminRole.AUDITOR), spec(A, AdminRole.AUDITOR)).validate()


@pytest.mark.parametrize("env", [e for e in Environment if e is not Environment.LOCAL])
def test_deployed_requires_two_admins(env: Environment) -> None:
    with pytest.raises(BootstrapError, match="at least two"):
        plan(env, spec(A, AdminRole.PLATFORM_ADMIN, AdminRole.SECURITY_ADMIN)).validate()


def test_deployed_requires_proposer_and_approver_to_differ() -> None:
    # Two admins, but only A can propose and approve: role changes would deadlock.
    both_on_one = plan(
        Environment.PRODUCTION,
        spec(A, AdminRole.PLATFORM_ADMIN, AdminRole.SECURITY_ADMIN),
        spec(B, AdminRole.AUDITOR),
    )
    with pytest.raises(BootstrapError, match="different administrators"):
        both_on_one.validate()


def test_deployed_valid_pair() -> None:
    plan(
        Environment.PRODUCTION, spec(A, AdminRole.PLATFORM_ADMIN), spec(B, AdminRole.SECURITY_ADMIN)
    ).validate()


def test_assurance_context_levels_are_restricted() -> None:
    assert _parse_contexts(["c1=mfa", "c2 = phishing_resistant_mfa"]) == {
        "c1": "MFA",
        "c2": "PHISHING_RESISTANT_MFA",
    }
    with pytest.raises(BootstrapError, match="ID=LEVEL"):
        _parse_contexts(["c1"])
    with pytest.raises(BootstrapError, match="level must be"):
        plan(
            Environment.LOCAL,
            spec(A, AdminRole.PLATFORM_ADMIN),
            assurance_context_map={"c1": "SINGLE_FACTOR"},
        ).validate()


def test_main_reports_configuration_errors_without_values(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in ("ENVIRONMENT", "POSTGRES_HOST", "BOOTSTRAP_DB_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BOOTSTRAP_DB_PASSWORD", "never-print-me")
    assert main(["--entra-tenant-id", str(TID), "--admin", str(A)]) == 2
    err = capsys.readouterr().err
    assert "environment: Field required" in err
    assert "never-print-me" not in err


def test_main_rejects_invalid_plan_before_connecting(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("POSTGRES_HOST", "127.0.0.1")
    monkeypatch.setenv("POSTGRES_PORT", "1")  # nothing listens: proves no connection is attempted
    monkeypatch.setenv("BOOTSTRAP_DB_PASSWORD", "x")
    assert main(["--entra-tenant-id", str(TID), "--admin", str(A)]) == 1
    assert "at least two administrators" in capsys.readouterr().err
