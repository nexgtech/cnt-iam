"""One-time platform bootstrap (ADR-029). Run as a Kubernetes Job: ``python -m app.ops.bootstrap``.

Creates, in a single transaction:

* the reserved platform tenant (``tenant_key = platform``) and its tenant policy,
* the Entra ID identity provider for the platform operator's directory,
* one principal, ``(issuer, oid)`` external identity, membership and fixed role
  assignments for each initial administrator,
* a ``SYSTEM`` audit event for everything created (``actor_reference = bootstrap:<release>``).

It refuses to run if a platform tenant or any active platform-admin assignment
already exists, so it can't be used to mint new administrators later.

Outside ``ENVIRONMENT=local`` it requires at least two different people, with
``PLATFORM_ADMIN`` and ``SECURITY_ADMIN`` held by different administrators.
Role assignments need an approver other than the proposer and the recipient,
so a single admin could never approve a second one.

It connects as ``central_iam_migrator``, the only role allowed to record
``SYSTEM`` audit actors (``record_audit_event``); the API's runtime login cannot
run it.
"""

import argparse
import json
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Annotated, Any, Self

import psycopg
from psycopg.types.json import Jsonb
from pydantic import Field, SecretStr, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.config import Environment, PostgresSslMode, build_conninfo, describe_validation_error
from app.security.admin import PLATFORM_TENANT_KEY, AdminRole

ENTRA_AUTHORITY = "https://login.microsoftonline.com/{tid}/v2.0"
_LOCK_KEY = "central_iam.bootstrap"
MIN_DEPLOYED_ADMINS = 2
MAX_RELEASE_LENGTH = 100

# Platform tenant defaults (ADR-020/022/024): pre-provisioned admins only, no
# guests, MFA minimum, conservative session limits.
DEFAULT_PLATFORM_POLICY: dict[str, Any] = {
    "membership_mode": "PREPROVISIONED",
    "allow_guest_users": False,
    "minimum_assurance": "MFA",
    "sso_idle_seconds": 3600,
    "sso_absolute_seconds": 28800,
    "refresh_idle_seconds": 3600,
    "access_token_seconds": 300,
    "upstream_logout": True,
}


class BootstrapError(RuntimeError):
    """The bootstrap cannot or must not run. The message is safe to print."""


class BootstrapSettings(BaseSettings):
    """Connection settings for the bootstrap job (migrator login, not the runtime role)."""

    model_config = SettingsConfigDict(env_file=None, extra="ignore", frozen=True)

    environment: Environment
    postgres_host: str
    postgres_port: Annotated[int, Field(ge=1, le=65535)] = 5432
    postgres_db: str = "central_iam"
    postgres_sslmode: PostgresSslMode = "verify-full"
    bootstrap_db_user: str = "central_iam_migrator"
    bootstrap_db_password: SecretStr
    bootstrap_release: str = "unversioned"

    @model_validator(mode="after")
    def _require_tls_outside_local(self) -> Self:
        if self.environment is not Environment.LOCAL and self.postgres_sslmode != "verify-full":
            raise ValueError(f"POSTGRES_SSLMODE must be 'verify-full' in {self.environment.value}")
        return self

    def conninfo(self) -> str:
        """libpq connection string. Contains the password: never log it."""
        return build_conninfo(
            host=self.postgres_host,
            port=self.postgres_port,
            dbname=self.postgres_db,
            user=self.bootstrap_db_user,
            password=self.bootstrap_db_password.get_secret_value(),
            sslmode=self.postgres_sslmode,
            connect_timeout=10,
            application_name="central-iam-bootstrap",
        )


@dataclass(frozen=True)
class AdminSpec:
    """One initial administrator, identified by their Entra object ID."""

    oid: uuid.UUID
    roles: frozenset[AdminRole]
    display_name: str | None = None

    @classmethod
    def parse(cls, value: str) -> "AdminSpec":
        """Parse ``<oid>[:ROLE,ROLE][:Display Name]``.

        Raises:
            BootstrapError: If the value is malformed.
        """
        oid_text, _, rest = value.partition(":")
        roles_text, _, display = rest.partition(":")
        try:
            oid = uuid.UUID(oid_text)
        except ValueError as exc:
            raise BootstrapError(f"admin oid {oid_text!r} is not a UUID") from exc
        try:
            roles = frozenset(
                AdminRole(r.strip().upper())
                for r in (roles_text or "PLATFORM_ADMIN,SECURITY_ADMIN").split(",")
                if r.strip()
            )
        except ValueError as exc:
            allowed = ", ".join(AdminRole)
            raise BootstrapError(f"unknown role in {roles_text!r}; allowed: {allowed}") from exc
        if not roles:
            raise BootstrapError(f"admin {oid} has no roles")
        return cls(oid=oid, roles=roles, display_name=display.strip() or None)


@dataclass(frozen=True)
class BootstrapPlan:
    """Everything the bootstrap will create."""

    environment: Environment
    entra_tenant_id: uuid.UUID
    admins: tuple[AdminSpec, ...]
    release: str
    platform_name: str = "Central IAM Platform"
    assurance_context_map: dict[str, str] = field(default_factory=dict)

    @property
    def issuer(self) -> str:
        """Exact Entra v2.0 issuer for the platform directory (ADR-018)."""
        return ENTRA_AUTHORITY.format(tid=self.entra_tenant_id)

    def validate(self) -> None:
        """Check the plan before touching the database.

        Raises:
            BootstrapError: If the plan is unsafe or inconsistent.
        """
        if not self.admins:
            raise BootstrapError("at least one --admin is required")
        oids = [a.oid for a in self.admins]
        if len(set(oids)) != len(oids):
            raise BootstrapError("each --admin oid may appear only once")
        if not self.release or len(self.release) > MAX_RELEASE_LENGTH:
            raise BootstrapError(f"release must be 1-{MAX_RELEASE_LENGTH} characters")
        for context_id, level in self.assurance_context_map.items():
            if level not in {"MFA", "PHISHING_RESISTANT_MFA"}:
                raise BootstrapError(
                    f"context {context_id!r}: level must be MFA or PHISHING_RESISTANT_MFA"
                )
        if self.environment is Environment.LOCAL:
            return
        if len(self.admins) < MIN_DEPLOYED_ADMINS:
            raise BootstrapError(
                f"{self.environment.value} requires at least two administrators "
                "(a single admin could never approve a second one)"
            )
        proposers = {a.oid for a in self.admins if AdminRole.PLATFORM_ADMIN in a.roles}
        approvers = {a.oid for a in self.admins if AdminRole.SECURITY_ADMIN in a.roles}
        if not any(p != s for p in proposers for s in approvers):
            raise BootstrapError(
                "PLATFORM_ADMIN and SECURITY_ADMIN must be held by different administrators, "
                "so role changes can be proposed by one and approved by another"
            )


@dataclass(frozen=True)
class CreatedAdmin:
    oid: uuid.UUID
    principal_id: uuid.UUID
    roles: tuple[str, ...]


@dataclass(frozen=True)
class BootstrapResult:
    platform_tenant_id: uuid.UUID
    identity_provider_id: uuid.UUID
    admins: tuple[CreatedAdmin, ...]

    def to_json(self) -> str:
        """Machine-readable summary (no secrets)."""
        return json.dumps(
            {
                "platform_tenant_id": str(self.platform_tenant_id),
                "identity_provider_id": str(self.identity_provider_id),
                "admins": [
                    {"oid": str(a.oid), "principal_id": str(a.principal_id), "roles": list(a.roles)}
                    for a in self.admins
                ],
            },
            indent=2,
        )


def _audit(  # noqa: PLR0917 - private helper; positional order mirrors the audit record
    conn: psycopg.Connection[Any],
    actor_reference: str,
    action: str,
    resource_type: str,
    resource_id: uuid.UUID,
    after: dict[str, Any],
) -> None:
    conn.execute(
        "SELECT central_iam.record_audit_event("
        "p_actor_type => 'SYSTEM', p_action => %s, p_resource_type => %s, "
        "p_resource_id => %s, p_outcome => 'SUCCESS', p_after_state => %s, "
        "p_actor_reference => %s)",
        (action, resource_type, resource_id, Jsonb(after), actor_reference),
    )


def run_bootstrap(conn: psycopg.Connection[Any], plan: BootstrapPlan) -> BootstrapResult:
    """Create the platform tenant and initial administrators atomically.

    Raises:
        BootstrapError: If already bootstrapped or the plan is invalid.
    """
    plan.validate()
    actor = f"bootstrap:{plan.release}"
    tenant_id, idp_id = uuid.uuid4(), uuid.uuid4()
    created: list[CreatedAdmin] = []

    with conn.transaction():
        # Serialise concurrent runs; the checks below then see a stable state.
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (_LOCK_KEY,))
        conn.execute("SELECT central_iam.set_request_context(NULL, NULL)")
        if conn.execute("SELECT 1 FROM central_iam.tenants WHERE is_platform_tenant").fetchone():
            raise BootstrapError("already bootstrapped: a platform tenant exists")
        if conn.execute(
            "SELECT 1 FROM central_iam.platform_admin_assignments WHERE status = 'ACTIVE'"
        ).fetchone():
            raise BootstrapError("already bootstrapped: an active platform-admin assignment exists")

        conn.execute(
            "INSERT INTO central_iam.tenants (id, tenant_key, name, status, is_platform_tenant) "
            "VALUES (%s, %s, %s, 'ACTIVE', true)",
            (tenant_id, PLATFORM_TENANT_KEY, plan.platform_name),
        )
        conn.execute("SELECT central_iam.set_request_context(%s, NULL)", (tenant_id,))
        _audit(
            conn,
            actor,
            "tenant.create",
            "tenant",
            tenant_id,
            {"tenant_key": PLATFORM_TENANT_KEY, "status": "ACTIVE", "is_platform_tenant": True},
        )

        policy_id = uuid.uuid4()
        conn.execute(
            "INSERT INTO central_iam.tenant_policies "
            "(id, tenant_id, policy_version, policy_config, status, effective_from) "
            "VALUES (%s, %s, 1, %s, 'ACTIVE', now())",
            (policy_id, tenant_id, Jsonb(DEFAULT_PLATFORM_POLICY)),
        )
        _audit(
            conn,
            actor,
            "tenant_policy.create",
            "tenant_policy",
            policy_id,
            {"policy_version": 1, "status": "ACTIVE", **DEFAULT_PLATFORM_POLICY},
        )

        conn.execute(
            "INSERT INTO central_iam.identity_providers "
            "(id, tenant_id, provider_name, entra_tenant_id, issuer, authority_url, status, "
            " assurance_context_map) VALUES (%s, %s, %s, %s, %s, %s, 'ACTIVE', %s)",
            (
                idp_id,
                tenant_id,
                "Platform Entra ID",
                plan.entra_tenant_id,
                plan.issuer,
                plan.issuer,
                Jsonb(plan.assurance_context_map),
            ),
        )
        _audit(
            conn,
            actor,
            "identity_provider.create",
            "identity_provider",
            idp_id,
            {
                "provider_type": "ENTRA_ID",
                "entra_tenant_id": str(plan.entra_tenant_id),
                "issuer": plan.issuer,
                "status": "ACTIVE",
                "assurance_context_map": plan.assurance_context_map,
            },
        )

        for admin in plan.admins:
            principal_id = uuid.uuid4()
            conn.execute(
                "INSERT INTO central_iam.principals (id, principal_type) VALUES (%s, 'HUMAN')",
                (principal_id,),
            )
            conn.execute(
                "INSERT INTO central_iam.external_identities "
                "(tenant_id, identity_provider_id, principal_id, issuer, subject, display_name) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (tenant_id, idp_id, principal_id, plan.issuer, str(admin.oid), admin.display_name),
            )
            membership_id = uuid.uuid4()
            conn.execute(
                "INSERT INTO central_iam.tenant_memberships "
                "(id, tenant_id, principal_id, membership_type, source, status) "
                "VALUES (%s, %s, %s, 'STANDARD', 'BOOTSTRAP', 'ACTIVE')",
                (membership_id, tenant_id, principal_id),
            )
            roles = tuple(sorted(admin.roles))
            for role in roles:
                assignment_id = uuid.uuid4()
                conn.execute(
                    "INSERT INTO central_iam.platform_admin_assignments "
                    "(id, principal_id, admin_role, assignment_source, status) "
                    "VALUES (%s, %s, %s, 'BOOTSTRAP', 'ACTIVE')",
                    (assignment_id, principal_id, role),
                )
                _audit(
                    conn,
                    actor,
                    "platform_admin_assignment.create",
                    "platform_admin_assignment",
                    assignment_id,
                    {
                        "principal_id": str(principal_id),
                        "admin_role": role,
                        "assignment_source": "BOOTSTRAP",
                        "status": "ACTIVE",
                    },
                )
            _audit(
                conn,
                actor,
                "principal.create",
                "principal",
                principal_id,
                {
                    "principal_type": "HUMAN",
                    "membership_id": str(membership_id),
                    "membership_source": "BOOTSTRAP",
                },
            )
            created.append(CreatedAdmin(oid=admin.oid, principal_id=principal_id, roles=roles))

    return BootstrapResult(
        platform_tenant_id=tenant_id, identity_provider_id=idp_id, admins=tuple(created)
    )


def _parse_contexts(values: Sequence[str]) -> dict[str, str]:
    contexts: dict[str, str] = {}
    for value in values:
        context_id, sep, level = value.partition("=")
        if not sep or not context_id:
            raise BootstrapError(f"--assurance-context {value!r} must be ID=LEVEL, e.g. c1=MFA")
        contexts[context_id.strip()] = level.strip().upper()
    return contexts


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Prints a JSON summary on success."""
    parser = argparse.ArgumentParser(prog="bootstrap", description="One-time platform bootstrap")
    parser.add_argument(
        "--entra-tenant-id",
        required=True,
        type=uuid.UUID,
        help="the platform operator's Entra directory (tid)",
    )
    parser.add_argument(
        "--admin",
        action="append",
        default=[],
        metavar="OID[:ROLES][:NAME]",
        help="initial admin: Entra object ID, optional roles (default "
        "PLATFORM_ADMIN,SECURITY_ADMIN) and display name; repeatable",
    )
    parser.add_argument("--platform-name", default="Central IAM Platform")
    parser.add_argument(
        "--assurance-context",
        action="append",
        default=[],
        metavar="ID=LEVEL",
        help="Conditional Access authentication context mapping, e.g. c1=MFA",
    )
    args = parser.parse_args(argv)

    try:
        settings = BootstrapSettings()
    except ValidationError as exc:
        print(f"bootstrap: {describe_validation_error(exc)}", file=sys.stderr)  # noqa: T201
        return 2
    try:
        plan = BootstrapPlan(
            environment=settings.environment,
            entra_tenant_id=args.entra_tenant_id,
            admins=tuple(AdminSpec.parse(a) for a in args.admin),
            release=settings.bootstrap_release,
            platform_name=args.platform_name,
            assurance_context_map=_parse_contexts(args.assurance_context),
        )
        plan.validate()  # before connecting: an unsafe plan never reaches the database
        with psycopg.connect(settings.conninfo(), autocommit=True) as conn:
            result = run_bootstrap(conn, plan)
    except BootstrapError as exc:
        print(f"bootstrap: {exc}", file=sys.stderr)  # noqa: T201
        return 1
    except psycopg.Error as exc:
        # Constraint/permission errors carry no secrets; connection errors may name the host.
        print(f"bootstrap: database error: {exc.__class__.__name__}: {exc}", file=sys.stderr)  # noqa: T201
        return 1
    print(result.to_json())  # noqa: T201 - the summary is the command's output
    if plan.environment is Environment.LOCAL and len(plan.admins) < MIN_DEPLOYED_ADMINS:
        print("bootstrap: note: outside local, two administrators are required", file=sys.stderr)  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
