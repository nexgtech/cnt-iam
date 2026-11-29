"""The role matrix must match SDD §13.3 exactly."""

import pytest

from app.security.admin import (
    HIGH_IMPACT_CAPABILITIES,
    REQUIRED_SCOPES,
    ROLE_MATRIX,
    AdminRole,
    Capability,
)

PA, SA, AU = AdminRole.PLATFORM_ADMIN, AdminRole.SECURITY_ADMIN, AdminRole.AUDITOR

# Transcribed from SDD §13.3 (Write/Read/Propose/Approve per role).
EXPECTED: dict[Capability, set[AdminRole]] = {
    Capability.SELF_READ: {PA, SA, AU},
    Capability.TENANT_READ: {PA, SA, AU},
    Capability.TENANT_WRITE: {PA},
    Capability.APPLICATION_READ: {PA, SA, AU},
    Capability.APPLICATION_WRITE: {PA},
    Capability.IDP_READ: {PA, SA, AU},
    Capability.IDP_WRITE: {SA},
    Capability.SIGNING_KEY_READ: {SA, AU},  # PLATFORM_ADMIN has no signing-key access
    Capability.SIGNING_KEY_WRITE: {SA},
    Capability.SESSION_READ: {SA, AU},
    Capability.SESSION_REVOKE: {SA},
    Capability.ADMIN_ASSIGNMENT_READ: {PA, SA, AU},
    Capability.ADMIN_ASSIGNMENT_PROPOSE: {PA},
    Capability.ADMIN_ASSIGNMENT_APPROVE: {SA},
    Capability.AUDIT_READ: {PA, SA, AU},
}


def test_every_capability_is_mapped() -> None:
    assert set(ROLE_MATRIX) == set(Capability)
    assert set(REQUIRED_SCOPES) == set(Capability)


@pytest.mark.parametrize("capability", list(Capability))
def test_matrix_matches_sdd(capability: Capability) -> None:
    assert set(ROLE_MATRIX[capability]) == EXPECTED[capability]


def test_auditor_can_never_write() -> None:
    writes = [c for c in Capability if not c.value.endswith(".read")]
    assert all(AU not in ROLE_MATRIX[c] for c in writes)


def test_propose_and_approve_need_different_roles() -> None:
    proposers = ROLE_MATRIX[Capability.ADMIN_ASSIGNMENT_PROPOSE]
    approvers = ROLE_MATRIX[Capability.ADMIN_ASSIGNMENT_APPROVE]
    assert not proposers & approvers


def test_writes_require_admin_write_scope() -> None:
    for capability in Capability:
        if capability.value.endswith(".read"):
            continue
        assert REQUIRED_SCOPES[capability] == {"admin.write"}


def test_audit_requires_audit_scope_only() -> None:
    assert REQUIRED_SCOPES[Capability.AUDIT_READ] == {"audit.read"}


def test_high_impact_set() -> None:
    assert {
        Capability.IDP_WRITE,
        Capability.SIGNING_KEY_WRITE,
        Capability.SESSION_REVOKE,
        Capability.ADMIN_ASSIGNMENT_PROPOSE,
        Capability.ADMIN_ASSIGNMENT_APPROVE,
    } == HIGH_IMPACT_CAPABILITIES
