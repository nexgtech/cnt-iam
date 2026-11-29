# Central Enterprise IAM — Documentation Index

**Documentation package:** Central Enterprise IAM  
**Package version:** 1.2  
**Date:** 28 November 2026  
**Status:** Harmonized, gap-closed baseline for implementation; not production certification.

## 1. Canonical documents

| Order | File | Authority |
|---|---|---|
| 1 | `docs/01-Central-IAM-Business-Requirements-BRD-v1.2.md` | Business scope, functional requirements, non-functional requirements and acceptance criteria |
| 2 | `docs/02-Central-IAM-System-Design-SDD-v3.0.md` | System behaviour, trust boundaries, authentication, authorization, token, session and deployment architecture |
| 3 | `docs/03-Central-IAM-Database-Design-DDD-v3.0.md` | Logical/physical database contract, constraints, RLS, audit, migration order and database validation |
| 4 | `docs/04-Central-IAM-Production-Architecture-Development-Blueprint-v1.2.md` | Engineering structure, implementation standards, testing, CI/CD and the single delivery roadmap |
| 5 | `docs/05-Central-IAM-ADR-Design-Gap-Resolutions-v1.0.md` | The single Architecture Decision Record register (ADR-001 to ADR-034) and pre-implementation verification gates |

## 2. Superseded document

`archive/Central-IAM-Visual-System-Design-v1.0-SUPERSEDED.md` is retained for historical context only. Do not use it as an implementation reference.

## 3. Authority and conflict resolution

- BRD defines what the product must do and what is in or out of MVP scope.
- SDD defines how the system behaves and the security/trust model.
- DDD defines the database entities, constraints, relationships, RLS and persistence rules.
- Blueprint defines how engineering implements and validates the design, and owns the roadmap.
- The ADR register records every architecture decision and its rationale. The other documents apply those decisions.

A document must not silently override another. If an implementation issue exposes a conflict, record or amend an ADR and update all affected documents, API contracts, migrations and tests in the same change.

## 4. Harmonized MVP decisions

1. Modular monolith using Python 3.12 and FastAPI.
2. PostgreSQL 15 is the durable source of truth; Redis is non-authoritative cache and ephemeral coordination.
3. Microsoft Entra ID is the initial upstream identity provider. It is integrated through one platform multi-tenant Entra application, a tenant-specific authority, a certificate credential and upstream PKCE (ADR-018).
4. Principal IDs are global and internal. The external identity key is the tenant-specific Entra issuer + `oid`, never `sub`, email or UPN. One Entra directory maps to one tenant (ADR-019).
5. Memberships are `PREPROVISIONED` by default, or `JIT_APP_ROLE` gated by Entra app-role assignment. Guests are allowed only by tenant policy (ADR-020).
6. The tenant is resolved through home-realm discovery and proven by the upstream issuer and `tid` (ADR-021).
7. Global application registration is separate from tenant-specific `application_tenant_access`, with optional per-application user assignment (ADR-030).
8. API resources and scopes are platform-registered and enabled per tenant through grants. Clients name the target API with RFC 8707 `resource` (ADR-023).
9. MVP authorization requires all of: active tenant, application, tenant access, IdP, principal and membership; an assignment where required; an active resource; approved resource and scope grants; and assurance policy. These are checked at authorization, SSO reuse and refresh.
10. Full tenant RBAC and tenant-delegated administration are deferred. Platform administration uses the platform tenant, fixed roles in `platform_admin_assignments`, an online check per request, step-up and a one-time bootstrap (ADR-029).
11. Interactive OIDC uses Authorization Code + PKCE S256 for every client, exact redirect URIs, state and nonce. Supported client types are `WEB` (confidential BFF), `NATIVE` (public) and `SERVICE` (tenant-bound client credentials). There are no public SPA clients (ADR-025, ADR-026).
12. Sessions have two levels: a Central IAM SSO session (cookie) and per-application sessions. Logout uses RP-Initiated Logout plus Back-Channel Logout (ADR-016, ADR-017).
13. ID tokens go to OIDC clients. Access tokens are RFC 9068 `at+jwt`, RS256, single-audience, 5 minutes by default. ID tokens are never API bearer tokens (ADR-024).
14. Entra performs primary authentication and MFA. Central IAM maps Conditional Access authentication-context evidence to assurance levels, and `UNKNOWN` never satisfies MFA (ADR-022).
15. Refresh tokens are opaque, stored only as keyed digests, rotated atomically, replay-protected and bounded by the SSO-session absolute lifetime.
16. Private signing keys remain in Azure Key Vault (HSM-backed, ADR-039). PostgreSQL stores public key metadata and external references only.
17. APIs validate access tokens locally with cached JWKS. High-risk APIs use introspection for immediate revocation (ADR-031).
18. PostgreSQL RLS is defense in depth. The app never connects as owner or superuser.
19. Administrative mutations are attributable and written through `SECURITY DEFINER` audit functions inside the business transaction, with transactional outbox delivery (ADR-027).
20. Event partitions keep at least 12 months of runway, with automated maintenance (ADR-028).

## 5. Naming convention

Use:
`<sequence>-Central-IAM-<Document-Type>-<Short-Title>-v<major>.<minor>.md`

- A two-digit sequence gives reading order.
- The product prefix is always `Central-IAM`.
- The document type is explicit: `BRD`, `SDD`, `DDD`, `Blueprint` or `ADR`.
- Use kebab-case; avoid `README(1)`, `-2`, duplicate version suffixes or ambiguous names.
- Increment the minor version for compatible clarifications and the major version for material architecture or scope changes.

## 6. Important validation status

The DDL baseline in `iam_api/migrations/` (`000_roles.sql` to `010_functions_and_grants.sql`) was rewritten to DDD v3.0 and verified on 28 November 2026 against fresh PostgreSQL 15.20 databases:
- it applies cleanly and repeatably;
- it produces 30 tables, 28 event partitions (399 days of runway) and 16 forced-RLS tenant tables;
- all 58 checks in `iam_api/tests/db/security_checks.sql` pass under the runtime role (`iam_api/scripts/verify_ddl.sh --fresh`).

Database checks alone do not prove protocol, concurrency, token-lifecycle or recovery correctness. Those are covered by later sprint tests.

## 7. Pre-implementation verification gates

See the ADR register §3. In summary:
- Sprint 0: DDL 000–010 applied and verified, including the runtime role, grants, audit functions and a partition runway of at least 12 months. **Done** at the database level; still to do is connecting the API as the runtime role.
- Before the first shared environment: the scheduled partition-maintenance job and runway alerts.
- Before Sprint 1 exit: OAuth/OIDC/JOSE library review.
- Before Sprint 2 exit: Entra ID-token claim behaviour (`acrs`, `amr`, `auth_time`, `acct`, `roles`) confirmed in a test directory.

## 8. Recommended next step

Begin Sprint 0 (Blueprint §20):
- Reset the local database volume and apply the DDL with `iam_api/scripts/apply_ddl.sh`; verify with `iam_api/scripts/verify_ddl.sh`.
- Establish the FastAPI foundation (uv project in `iam_api/`): configuration, logging, error handling, health checks, a database session that sets tenant context, and local test tooling.
- CI is not available yet. Build and run every quality gate locally first, so it can be moved into a pipeline later unchanged.
