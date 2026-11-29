# Central Enterprise IAM — Database Design Specification

| Metadata | Value |
|---|---|
| Document ID | CEIAM-DDD |
| Version | 3.0 |
| Date | 28 November 2026 |
| Database | PostgreSQL 15 |
| Backend | Python 3.12 / FastAPI |
| Status | Canonical logical/physical design baseline; SQL execution and security validation remain evidence-gated |
| Aligns with | BRD v1.2, System Design v3.0, ADR register v1.0 |
| DDL directory | `iam_api/migrations/` (baseline `000_roles.sql` to `010_functions_and_grants.sql`, then forward scripts `011_…`) |
| DDL verification | `iam_api/tests/db/security_checks.sql`, run with `iam_api/scripts/verify_ddl.sh` |

> **Key custody (ADR-039, 29 November 2026):** secrets, signing keys and certificates are held in **Azure Key Vault** (Premium, HSM-backed) with AKS Workload Identity. Where this document says "Vault" or "Vault transit", read Azure Key Vault and its key **sign** operation.

## Document control

This document is the authoritative database design reference. It describes the intended schema and constraints; it is not a substitute for reviewing and executing the actual migration SQL.

**v3.0 changes (material).** These close the pre-implementation design gaps recorded in `docs/05-Central-IAM-ADR-Design-Gap-Resolutions-v1.0.md`:
- Two-level sessions: `sso_sessions` + `application_sessions`, replacing `sessions` (ADR-016).
- Back-channel logout delivery outbox `logout_notifications` (ADR-017).
- External identity key is the tenant-specific issuer + Entra `oid`; an issuer is unique platform-wide (ADR-019).
- API resources and scopes are global and platform-registered; grants stay tenant-scoped (ADR-023).
- Client credentials move to `application_credentials` (ADR-025).
- Service applications are bound to one tenant and one service principal (ADR-026).
- Audit and authentication events are written only through `SECURITY DEFINER` functions (ADR-027).
- Partition runway of 12 months plus automation (ADR-028).
- Optional per-application user assignment (ADR-030).

## 1. Executive assessment

The v2.1 baseline had a sound tenant-consistency approach (global principals, global client registration, tenant application access, composite foreign keys, RLS as defense in depth). The pre-implementation review found gaps that would have blocked implementation: no SSO session, an ambiguous upstream identity key, tenant-owned API audiences that prevented shared multi-tenant APIs, no service-client binding, no client-credential storage model, an unresolved conflict between atomic audit writes and audit-role separation, and less than three months of event-partition runway.

Version 3.0 resolves these. No environment holds data yet, so the DDL in `iam_api/migrations/` was rewritten in place as a fresh-install baseline (`000`–`010`, §11) rather than extended with forward migrations. Once any shared environment holds data, every change must be a new forward script; applied scripts are never edited.

**Verified state (28 November 2026).** Scripts 000–010 apply cleanly to a fresh PostgreSQL 15.20 database, and the install is repeatable on a second fresh database. The result is:
- 30 tables plus 28 monthly event partitions (November 2026 to December 2027), giving 399 days of runway;
- 16 tenant tables with forced RLS and 16 isolation policies.

The 58 checks in `iam_api/tests/db/security_checks.sql` pass under the real runtime role. They cover:
- catalog ownership, role attributes and the absence of `PUBLIC` grants;
- cross-tenant read, write and update isolation, and missing or malformed context;
- pre-tenant lookups;
- the audit write path and actor attribution;
- identity, application, credential, grant, session and token constraints;
- platform-admin and signing-key rules.

The §12 items not covered by that script still require application-level and operational tests: concurrency, end-to-end protocol, backup/restore and load.

## 2. Confirmed architecture decisions

| Concern | Decision |
|---|---|
| Identity | Global internal `principals`; identity is never email/UPN |
| Federation | Tenant-specific Microsoft Entra ID provider record using the tenant-specific v2.0 authority; one directory (issuer) per Central IAM tenant |
| External identity key | `(issuer, subject)`, where subject = Entra `oid` |
| Application registration | Global application/client registration |
| Tenant app access | Separate `application_tenant_access` record per tenant/application; optional per-user assignment |
| Authorization MVP | Active tenant + active app access + active membership (+ assignment if required) + global API resource + tenant scope grants + assurance |
| Full RBAC | Deferred; do not deploy `roles`, `role_scopes`, `membership_roles` in MVP |
| API resources | Global, platform-registered; audiences unique globally; enabled per tenant through grants |
| Sessions | `sso_sessions` (browser SSO) → `application_sessions` (per client) → refresh-token families |
| Access tokens | Central IAM JWTs (RFC 9068); APIs validate locally using trusted cached JWKS |
| Refresh tokens | Opaque high-entropy values; only keyed HMAC digests stored |
| Client credentials | `application_credentials`: secret digests or registered public keys; at most two active |
| Durable state | PostgreSQL |
| Ephemeral state | Redis, never sole source of truth for sessions or refresh-token state |
| Signing keys | Vault/KMS/HSM; DB stores public JWK and external key reference only |
| Audit | Append-only partitioned PostgreSQL tables written through `SECURITY DEFINER` functions, plus durable SIEM/archive export |
| Admin | Platform tenant + `platform_admin_assignments`; tenant RBAC deferred |

## 3. Logical model and table inventory

### 3.1 MVP core tables

| Domain | Tables | Scope | Purpose |
|---|---|---|---|
| Tenant registry | `tenants` | Global (platform registry) | Tenant lifecycle |
| Tenant configuration | `tenant_domains`, `tenant_policies` | Tenant | Verified domains, versioned tenant policies |
| Global identity | `principals` | Global | Stable internal human/service principal IDs |
| Federation | `identity_providers`, `external_identities` | Tenant | Tenant IdP configuration and `(issuer, oid)` mapping |
| Membership | `tenant_memberships` | Tenant | Principal's access/lifecycle in a tenant |
| Global app registration | `applications`, `application_redirect_uris`, `application_credentials` | Global | Client ID, type, auth method, redirect/logout URI allowlists, credentials |
| Tenant app access | `application_tenant_access`, `application_user_assignments` | Tenant | Per-tenant enablement and optional per-member assignment |
| API catalog | `api_resources`, `oauth_scopes` | Global | Platform-registered audiences and their scopes |
| API authorization | `application_resource_grants`, `application_scope_grants` | Tenant | Tenant approval of an application's access to a resource and scopes |
| Authentication state | `sso_sessions`, `application_sessions`, `authorization_codes`, `refresh_token_families`, `refresh_tokens` | Tenant | SSO, per-client sessions and token lifecycle |
| Logout delivery | `logout_notifications` | Tenant | Durable back-channel logout delivery |
| Signing | `signing_keys`, `key_rotation_events` | Global | Public key metadata and lifecycle events |
| Platform admin | `platform_admin_assignments` | Global | Platform-admin role assignments |
| Audit | `auth_events`, `audit_events`, `audit_export_outbox` | Event (tenant column nullable) | Authentication evidence, administrative history and reliable export |
| Optional governance | `admin_approvals` | Special | Include only if MVP requires dual-control approvals |

### 3.2 Deferred tables

Do not create these in the MVP migration set:

- Tenant RBAC: `roles`, `role_scopes`, `membership_roles`.
- Platform permission catalog: `platform_permissions`, `platform_role_permissions`.
- Local break-glass authentication: `platform_admin_auth_methods`, `platform_admin_webauthn_credentials`, `platform_admin_recovery_events`.
- Cross-tenant principal linking tables.
- SCIM provisioning state.

The platform administrator authenticates through the reserved **platform tenant** and its Entra directory (ADR-029). A shared default local administrator/password is prohibited. Tenant-delegated administration is deferred from MVP.

### 3.3 Key column contracts

Column lists below are the minimum contract; standard metadata (§5.1) applies to every mutable table. The DDL in `iam_api/migrations/` is the authoritative column-level definition, including the exact names, enums, check constraints and indexes. It adds the following details:
- `signing_keys` has a `PUBLISHED` state between `GENERATED` and `ACTIVE`, and a check that activation is at least 24 h after publication.
- `platform_admin_assignments` has `assignment_source` (`ADMIN`/`BOOTSTRAP`) and a `PENDING` state, so proposal and approval are separate.
- Refresh tokens and client secrets record the HMAC key version (`digest_key_version`, `secret_key_version`).
- A partial unique index allows only one `ACTIVE` refresh token per family.

**`tenants`**: `id`, `tenant_key` (unique, immutable, public), `name`, `status` ∈ {`PROVISIONING`,`ACTIVE`,`SUSPENDED`,`RETIRING`,`RETIRED`}, `is_platform_tenant` (boolean; at most one row true, enforced by partial unique index).

**`tenant_policies`**: versioned; exactly one active version per tenant. The policy document must at least define:
- `membership_mode` ∈ {`PREPROVISIONED`,`JIT_APP_ROLE`}, default `PREPROVISIONED`, plus `jit_required_app_role`.
- `allow_guest_users` (default `false`).
- `minimum_assurance` ∈ {`SINGLE_FACTOR`,`MFA`,`PHISHING_RESISTANT_MFA`}.
- `sso_idle_seconds`, `sso_absolute_seconds`, `refresh_idle_seconds`, `access_token_seconds` (each bounded by the platform maximums in ADR-024).
- `upstream_logout` (boolean).
Validate the document against a versioned JSON schema in the service layer before activation.

**`identity_providers`**:
- Identity: `id`, `tenant_id`, `provider_type` = `ENTRA_ID`, `entra_tenant_id` (`tid`), `issuer` (exact `https://login.microsoftonline.com/{tid}/v2.0`), `authority_url`, `status`.
- Mapping: `assurance_context_map` (JSON mapping `acrs` IDs to levels), `allowed_claims`.
- Rules: partial unique index on `issuer` where status ≠ `RETIRED`, so one directory belongs to one tenant.
- App ownership (ADR-036, migration `011`): `app_ownership` is `PLATFORM_APP` (the platform credential lives in Vault, ADR-018) or `CUSTOMER_APP`. A customer app adds:
  - `entra_client_id` and `client_auth_method`;
  - `client_secret_reference`: `vault:<path>` only; the value is never stored;
  - `certificate_thumbprint`, for certificate auth only;
  - observed state: `credential_status`, `credential_expires_at`, `credential_checked_at`, `credential_check_code`.

  A check constraint makes the two ownership shapes mutually exclusive.

**`external_identities`**:
- Columns: `id`, `tenant_id`, `identity_provider_id`, `principal_id`, `issuer`, `subject` (Entra `oid`), `provider_sub` (diagnostic only, never used for lookup), `is_guest`, display attributes (`email`, `display_name`), `first_linked_at`, `last_authenticated_at`.
- Constraints: unique `(issuer, subject)`; composite FK `(tenant_id, identity_provider_id, issuer)` → `identity_providers`.
- The email index, if any, is for administrative search only and must never be used in login resolution.

**`tenant_memberships`**: `id`, `tenant_id`, `principal_id`, `membership_type` ∈ {`STANDARD`,`GUEST`,`SERVICE`}, `source` ∈ {`PREPROVISIONED`,`JIT`,`BOOTSTRAP`}, `status` ∈ {`ACTIVE`,`SUSPENDED`,`REVOKED`,`EXPIRED`}, `expires_at`. Unique `(tenant_id, principal_id)`.

**`applications`**:
- Identity and type: `id`, `client_id` (unique), `name`, `application_type` ∈ {`WEB`,`NATIVE`,`SERVICE`}, `client_auth_method` ∈ {`PRIVATE_KEY_JWT`,`TLS_CLIENT_AUTH`,`CLIENT_SECRET_BASIC`,`NONE`}, `grant_types`, `status`.
- Ownership: `owner_reference` (accountable owner/team; FR-APP-001).
- Logout: `backchannel_logout_uri` (nullable, HTTPS, `WEB` only).
- Service binding: `service_tenant_id` and `service_principal_id`.
- Check constraints:
  - `SERVICE` ⇔ `grant_types = {client_credentials}` ⇔ `service_tenant_id` and `service_principal_id` NOT NULL ⇔ auth method ∈ {`PRIVATE_KEY_JWT`,`TLS_CLIENT_AUTH`}.
  - `NATIVE` ⇔ auth method `NONE`.
  - `WEB` ⇒ auth method ≠ `NONE`.
  - `SPA` is not an allowed type (ADR-025).
- Composite FK `(service_tenant_id, id)` → `application_tenant_access(tenant_id, application_id)` is added as `DEFERRABLE INITIALLY DEFERRED`, so the application and its single tenant-access row can be created in one transaction.

**`application_redirect_uris`**: `uri_type` ∈ {`LOGIN`,`POST_LOGOUT`}. Exact string storage, unique `(application_id, uri_type, redirect_uri)`. HTTPS only, except RFC 8252 loopback (`http://127.0.0.1`/`[::1]`, port ignored at match time) and private-use schemes for `NATIVE`. No fragments; no wildcards.

**`application_credentials`**:
- Columns: `id`, `application_id`, `credential_type` ∈ {`SECRET_DIGEST`,`PUBLIC_JWK`,`MTLS_CERT_THUMBPRINT`}, `kid`, `secret_digest` (HMAC-SHA-256, keyed, versioned key ID), `public_jwk`, `cert_thumbprint_s256`, `status` ∈ {`ACTIVE`,`REVOKED`,`EXPIRED`}, `not_before`, `expires_at`.
- Constraint: at most two `ACTIVE` credentials per application, enforced by a trigger.
- Never store a raw secret or private key.

**`application_tenant_access`**: unique `(tenant_id, application_id)`, `status` ∈ {`PENDING`,`ACTIVE`,`SUSPENDED`,`REVOKED`,`EXPIRED`}, `expires_at`, `granted_by`, `approved_by`, `assignment_required` (default `false`).

**`application_user_assignments`**: `id`, `tenant_id`, `application_id`, `membership_id`, `status`. Composite FKs `(tenant_id, application_id)` → `application_tenant_access` and `(tenant_id, membership_id)` → `tenant_memberships`; unique `(tenant_id, application_id, membership_id)`.

**`api_resources`** (global): `id`, `resource_key` (unique), `name`, `audience` (unique absolute URI, no fragment), `status`, `owner_reference`, `introspection_client_id` (nullable FK → `applications`, confidential only).

**`oauth_scopes`** (global): `id`, `resource_id`, `scope_value`, `status`. Unique `(resource_id, scope_value)` and `(resource_id, id)`. The scope string must not collide with the OIDC protocol scopes `openid`, `profile`, `email` or `offline_access`.

**`application_resource_grants`** (tenant): `id`, `tenant_id`, `application_id`, `resource_id`, `status` ∈ {`PENDING`,`APPROVED`,`SUSPENDED`,`REVOKED`}. Composite FK `(tenant_id, application_id)` → `application_tenant_access`; FK `resource_id` → `api_resources`. Unique `(tenant_id, application_id, resource_id)` and `(tenant_id, id, resource_id)`.

**`application_scope_grants`** (tenant): `id`, `tenant_id`, `application_resource_grant_id`, `resource_id`, `scope_id`, `status`. Composite FK `(tenant_id, application_resource_grant_id, resource_id)` → `application_resource_grants` and `(resource_id, scope_id)` → `oauth_scopes(resource_id, id)`. This guarantees the scope belongs to the granted resource.

**`sso_sessions`** (tenant):
- Columns: `id`, `tenant_id`, `principal_id`, `membership_id`, `identity_provider_id`, `sid` (unique random public identifier used in tokens), `cookie_digest` (SHA-256 of the cookie value; unique), `status` ∈ {`ACTIVE`,`REVOKED`,`EXPIRED`}, `authenticated_at`, `auth_time`, `auth_time_source` ∈ {`UPSTREAM_CLAIM`,`FORCED_REAUTH`,`TOKEN_ISSUED`} (015; only the first two prove freshness, SDD §5.3), `assurance_level`, `acr`, `amr`, `authn_context`, `last_seen_at`, `idle_expires_at`, `absolute_expires_at`, `revoked_at`, `revocation_reason`.
- Composite FK `(tenant_id, membership_id, principal_id)` → `tenant_memberships`.

**`application_sessions`** (tenant; replaces `sessions`):
- Columns: `id`, `tenant_id`, `sso_session_id`, `principal_id`, `membership_id`, `application_id`, `status`, `created_at`, `expires_at`, `revoked_at`, `revocation_reason`.
- Composite FKs:
  - `(tenant_id, sso_session_id, principal_id)` → `sso_sessions`
  - `(tenant_id, membership_id, principal_id)` → `tenant_memberships`
  - `(tenant_id, application_id)` → `application_tenant_access`
- Check: `expires_at` ≤ the parent's `absolute_expires_at`, enforced in the service layer and checked by a trigger.

**`authorization_codes`** (tenant):
- Columns: `code_digest` (SHA-256), `tenant_id`, `application_id`, `application_session_id`, `principal_id`, `redirect_uri`, `code_challenge`, `nonce`, `scopes`, `resources` (RFC 8707 list), `auth_time`, `expires_at`, `consumed_at`.
- Composite FK to `application_sessions`.

**`refresh_token_families`** (tenant): bound to `application_session_id`, `application_id`, `resource_set`, `scope_set`, `absolute_expires_at`, `revoked_at`, `revocation_reason`, `originating_code_digest` (so tokens can be revoked on authorization-code replay, RFC 6749 §4.1.2).

**`refresh_tokens`** (tenant): `token_digest` (HMAC, keyed, versioned), `family_id`, `parent_token_id` (same family), `status` ∈ {`ACTIVE`,`CONSUMED`,`REVOKED`,`EXPIRED`}, `idle_expires_at`, `consumed_at`.

**`logout_notifications`** (tenant): `id`, `tenant_id`, `sso_session_id`, `application_id`, `delivery_status` ∈ {`PENDING`,`DELIVERED`,`RETRY`,`DEAD_LETTER`}, `attempt_count`, `next_attempt_at`, `last_error_code`. Never store the signed logout token; regenerate it per attempt.

**`platform_admin_assignments`** (global): `principal_id`, `role` ∈ {`PLATFORM_ADMIN`,`SECURITY_ADMIN`,`AUDITOR`}, `status`, `granted_by`, `approved_by`, `expires_at`. Unique active `(principal_id, role)`. The service layer requires the principal to hold an active membership in the platform tenant. `granted_by` ≠ `principal_id` (check constraint).

## 4. Critical relationship rules

### 4.1 Global application registration

`applications` has no `tenant_id`. Its `client_id` is globally unique. Redirect URIs and credentials are application-level.

`application_tenant_access` contains one row for each tenant/application pair, unique on `(tenant_id, application_id)`. The row is retained when suspended or revoked; never delete it to represent a lifecycle change. A `SERVICE` application has exactly one tenant-access row, for `service_tenant_id`.

A global client ID alone does not authorize a tenant. On every authorization, SSO reuse and refresh transaction the service verifies:

1. The application is globally active.
2. The tenant is active.
3. The `(tenant_id, application_id)` access row is active and not expired.
4. The tenant's identity provider is active and trusted.
5. The principal is active and its membership in the tenant is active and unexpired.
6. If `assignment_required`, an active `application_user_assignments` row exists.
7. Each requested API resource is active and has an approved resource grant for the tenant/application; each requested scope is active and has an active scope grant.
8. Tenant policy and assurance requirements are satisfied.

Tenant selection comes from the home-realm discovery flow (ADR-021), is bound into the authorization transaction, and is proven by the upstream issuer and `tid`. A browser-supplied tenant ID, header or URL parameter is only a routing hint.

### 4.2 Tenant and principal consistency

Composite foreign keys ensure that:

- An external identity's IdP and issuer belong to the same tenant.
- An SSO session's membership belongs to the same tenant and principal.
- An application session belongs to an SSO session of the same tenant and principal, and its application has tenant access in that tenant.
- An authorization code references an application session of the same tenant, application and principal.
- A refresh-token family references an application session and application bound together.
- A refresh-token parent belongs to the same family.
- An application user assignment references tenant access and a membership of the same tenant.
- A scope grant belongs to the same tenant and resource grant, and the scope belongs to that resource.

These relationships prevent common cross-tenant data-integrity defects. They do not replace runtime checks of status, expiry, revocation or policy.

### 4.3 API resources and scope semantics

API resources and scopes are platform-registered (ADR-023). Tenancy is expressed only through `application_resource_grants` and `application_scope_grants`.

A scope grant is effective only if all of the following are true, checked in the same transaction:
- the scope is active;
- the resource is active;
- the parent resource grant is approved;
- the tenant application access is active.

Access tokens always carry `tenant_id`; shared APIs enforce tenant and object authorization from it.

## 5. CRUD actor attribution and audit requirements

### 5.1 Standard mutable-row metadata

Every mutable configuration/business table has `created_at`, `created_by`, `updated_at`, `updated_by` and `version` (optimistic concurrency).

Actor IDs refer to the internal `principals.id`, never email/UPN/display name. The trigger `central_iam.set_updated_metadata()` sets update timestamps, increments `version` and uses the transaction-local `app.actor_principal_id`. The backend sets this context inside the same transaction after authentication. Clients never submit actor IDs.

`created_by`/`updated_by` may be NULL only for controlled bootstrap, system or migration operations. Those operations write an audit event with `actor_type` `SYSTEM` or `MIGRATION` and a stable non-secret `actor_reference`.

Immutable records (authorization codes, refresh tokens, events) use lifecycle fields and append-only history instead of generic update metadata.

### 5.2 What to audit

At minimum audit:

- Tenant create/update/suspend/retire and domain verification changes.
- Tenant policy create/update/activate/deactivate.
- IdP create/update/disable and trust/configuration changes.
- External identity link/unlink; membership create (including JIT), suspend and revoke.
- Global application registration, redirect URI and credential changes.
- Tenant application access grant/approval/suspend/revoke/expiry and user assignments.
- API resource, scope and application grant changes.
- Platform-admin assignment and revocation; approval decisions.
- SSO/application session revocation, logout and back-channel delivery failures; refresh-token reuse detection.
- Signing-key generation, activation, publication, retirement and compromise.
- Failed/denied administrative actions.

Capture allowlisted, redacted before/after snapshots. Never store passwords, client secrets, private keys, raw access/refresh/ID tokens, authorization codes, cookies, PKCE verifiers, client assertions or unnecessary personal data.

### 5.3 Audit write path and durability (ADR-027)

- Events are written only through `central_iam.record_audit_event(...)` and `central_iam.record_auth_event(...)`. These are `SECURITY DEFINER` functions owned by the `NOLOGIN` role `central_iam_audit_writer`, with `SET search_path = pg_catalog, central_iam`.
- The functions take actor and tenant from `app.actor_principal_id`/`app.tenant_id`, insert the event and its `audit_export_outbox` row, and run inside the caller's business transaction. If the audit write fails, the business change rolls back.
- When called by the runtime role, the functions reject actor types `SYSTEM` and `MIGRATION`.
- A separate worker exports outbox rows to SIEM/immutable archive with retries and dead-letter handling. SIEM availability is never a reason to drop the local event.
- Runtime roles cannot insert, update, delete or truncate event or outbox rows directly. Retention, legal hold and partition detach/drop are performed by `central_iam_partition_manager` under documented approval.

## 6. Authentication and token data handling

- **Authorization codes:** 256-bit random; store only the SHA-256 digest; 60-second lifetime; consumed atomically once. Bound to client, exact redirect URI, PKCE S256 challenge, nonce, resources, scopes, tenant, principal and application session. On replay of a consumed code, revoke the refresh family it produced.
- **Refresh tokens:** 256-bit random; store keyed HMAC-SHA-256 digests using a dedicated versioned key from Vault. The key is loaded into process memory at startup and on rotation; there is no per-request Vault call. Rotate on every use. Lock the current token row (`SELECT … FOR UPDATE`) during rotation. A replayed token revokes its family and application session and emits a high-priority security event.
- **Client secrets:** keyed HMAC-SHA-256 digest only; constant-time comparison; shown once at creation.
- **Client assertions (`private_key_jwt`):** never stored. `jti` replay cache in Redis until assertion expiry. Redis unavailable ⇒ reject (fail closed).
- **SSO cookie:** store only the SHA-256 digest of the cookie value.
- **Access, ID and logout tokens:** never stored.
- **Signing keys:** only the public JWK and external key reference in PostgreSQL.
- **Revocation workflows:** revoking a membership, tenant application access, application user assignment or tenant runs an explicit transactional workflow. The workflow revokes the affected SSO sessions, application sessions and refresh families and enqueues back-channel logout notifications. Locally validated JWTs stay usable until expiry (at most 5 minutes by default) unless the API uses introspection (ADR-031).

## 7. Tenant isolation and RLS

The SQL enables and forces RLS on every tenant-scoped table in §3.1 using transaction-local `app.tenant_id`. The tenant-scoped tables are:
- `tenant_domains`, `tenant_policies`, `identity_providers`, `external_identities`, `tenant_memberships`
- `application_tenant_access`, `application_user_assignments`, `application_resource_grants`, `application_scope_grants`
- `sso_sessions`, `application_sessions`, `authorization_codes`, `refresh_token_families`, `refresh_tokens`
- `logout_notifications`

`admin_approvals` is included if it is deployed.

The runtime application must:

1. Authenticate and authorize the request before setting tenant context.
2. Begin a database transaction.
3. Set `app.tenant_id` with `SET LOCAL` (or `set_config(..., true)`) from the trusted resolved tenant context.
4. Set `app.actor_principal_id` from the authenticated internal principal for mutations.
5. Execute tenant-scoped SQL and commit/rollback.
6. Never reuse tenant/actor context outside the transaction. Use transaction-mode pooling only with `SET LOCAL`.

Some lookups have to happen before the tenant is known:
- home-realm discovery: tenant by `tenant_key`, a verified domain;
- the callback: the IdP by issuer;
- SSO reuse: by cookie digest;
- `/token`: by authorization-code or refresh-token digest;
- back-channel logout: by `sid`.

These go through `SECURITY DEFINER` functions (`central_iam.resolve_*`). The functions are owned by the `NOLOGIN` role `central_iam_tenant_resolver`, the only `BYPASSRLS` role. It holds `SELECT` on just the tables those lookups read. Each function returns only the tenant ID and the row identifier needed to set tenant context; tenant-scoped reads then happen under normal RLS. Runtime never receives broad grants on tenant tables.

Background workers do not bypass RLS. They read the global `tenants` registry and process each tenant with its own transaction-local context.

**Important limitation:** a custom PostgreSQL GUC is not a cryptographically protected tenant identity. A compromised application role that can execute arbitrary SQL may change it. RLS is defense in depth. Use a non-owner runtime role with no `BYPASSRLS`, no superuser rights, parameterized queries and strict API authorization.

Global tables are not tenant-RLS tables: `tenants`, `principals`, `applications`, `application_redirect_uris`, `application_credentials`, `api_resources`, `oauth_scopes`, `signing_keys`, `key_rotation_events` and `platform_admin_assignments`. Expose them only through narrowly authorized platform services. `admin_approvals` needs a dedicated access policy before enabling runtime access.

## 8. Database roles and privilege model

`000_roles.sql` creates every role as `NOLOGIN`. Each environment enables `LOGIN` (password or certificate) only for the roles its workloads use, through its own secret management. Grants are in `010_functions_and_grants.sql`. Nothing is granted to `PUBLIC`.

| Role | Login | Rights |
|---|---|---|
| `central_iam_owner` | `NOLOGIN` | Owns schema, tables and functions; subject to forced RLS like any role |
| `central_iam_migrator` | Pipeline / bootstrap only | Member of owner for DDL; the only caller allowed to record `SYSTEM`/`MIGRATION` audit actors |
| `central_iam_runtime` | API pods | `SELECT`/`INSERT`/`UPDATE` on operational tables, plus `DELETE` only on redirect URIs; `EXECUTE` on context, event and lookup functions; no ownership, superuser, `BYPASSRLS`, `TRUNCATE` or event/outbox access |
| `central_iam_worker` | Background workers | Logout delivery and expiry cleanup under normal RLS (per-tenant context); no `BYPASSRLS` |
| `central_iam_audit_writer` | `NOLOGIN` | Owns `record_audit_event`/`record_auth_event`; `INSERT` on event and outbox tables |
| `central_iam_tenant_resolver` | `NOLOGIN`, `BYPASSRLS` | Owns the `resolve_*` lookup functions only; `SELECT` on the tables they read |
| `central_iam_audit_reader` | Auditor tooling | `SELECT` on event tables |
| `central_iam_export_worker` | Audit export worker | `SELECT` events and outbox, `UPDATE` delivery columns only, `DELETE` delivered outbox rows |
| `central_iam_partition_manager` | Maintenance job | `EXECUTE` `ensure_event_partitions`, `create_event_partitions`, `event_partition_runway_days`; detach/drop is an approved owner-level operation |

Local development uses the same role split. The application must never connect as the owner or as a superuser in any environment, because that bypasses RLS and invalidates isolation tests.

## 9. Partitioning and retention (ADR-028)

`auth_events` and `audit_events` are partitioned monthly by `occurred_at` with composite primary key `(occurred_at, id)`.

- `008_audit_events.sql` creates monthly partitions from November 2026 through December 2027 by calling `central_iam.create_event_partitions()`, which is idempotent. At go-live, at least 12 future months must exist.
- `central_iam.ensure_event_partitions(p_months_ahead)` keeps future partitions in place, and `central_iam.event_partition_runway_days()` reports the remaining runway.
- **Local development does not need a scheduled job**, because the baseline provides more than a year of runway. Before the first shared environment (integration/staging), schedule `ensure_event_partitions(3)` daily as `central_iam_partition_manager`. Alert when `event_partition_runway_days()` drops below 60, and raise a critical alert below 30.
- No default partition. A missing partition fails closed.
- Before a partition is detached, all `audit_export_outbox` rows referencing it must be `DELIVERED`, with delivery proof retained, and then removed.

Retention values must be confirmed with legal, security and customer contracts. Starting policy:

- Authorization codes: purge 24 hours after expiry.
- Refresh tokens/families: retain consumed/revoked rows for 30 days for replay investigation, then purge.
- SSO/application sessions: retain revoked/expired metadata for 90 days.
- Authentication events: per security/regulatory requirement (proposed 1 year online plus archive).
- Administrative audit: longer retention, immutable archive and legal hold support (proposed 7 years in archive).
- Outbox and logout notifications: delete delivered rows after 30 days.

Partition drop is destructive. It requires approval, archive verification and retention-policy checks.

## 10. Indexing and performance notes

The schema includes indexes for common tenant/status, principal/status, expiry, membership, grant and audit access paths, plus:
- unique lookups on `sso_sessions.cookie_digest`, `sso_sessions.sid`, `refresh_tokens.token_digest` and `authorization_codes.code_digest`;
- an `external_identities (issuer, subject)` lookup;
- a partial unique index on `identity_providers.issuer` for active rows.

Before production:

- Capture representative `EXPLAIN (ANALYZE, BUFFERS)` for:
  - home-realm discovery, login callback resolution, membership and assignment lookup;
  - scope evaluation, code redemption, refresh rotation;
  - SSO reuse, session revocation and audit search.
- Add indexes only from measured query plans; use partial indexes for active/undelivered subsets.
- Keep authorization queries tenant-bound and avoid N+1 reads.
- Use connection pooling with a calculated pool budget across all pods and workers.
- Keep refresh rotation and code consumption transactions short and deterministic.
- Use optimistic `version` checks for configuration updates. The API exposes `version` as an `ETag` and rejects stale writes with `412` (missing `If-Match` → `428`).

## 11. DDL scripts and apply order

Fresh-install baseline in `iam_api/migrations/`, applied in order by a superuser/DBA with `psql -v ON_ERROR_STOP=1`. Every script is one transaction. Scripts 001–010 run as `central_iam_owner` (`SET LOCAL ROLE`).

| # | Script | Contents |
|---|---|---|
| 0 | `000_roles.sql` | Cluster roles (§8), all `NOLOGIN`; database `CONNECT`/`CREATE` grants; `PUBLIC` loses `CREATE`/`TEMPORARY` |
| 1 | `001_foundation.sql` | Schema (no `PUBLIC` access), metadata trigger function, append-only guard, `current_tenant_id()`, `current_actor_principal_id()` |
| 2 | `002_tenants_principals.sql` | `tenants` (single platform tenant), `tenant_domains`, `tenant_policies` (mandatory keys, platform lifetime maximums), `principals` |
| 3 | `003_federation_memberships.sql` | `identity_providers` (tenant-specific Entra authority enforced, issuer unique platform-wide), `external_identities` (unique issuer + `oid`), `tenant_memberships` |
| 4 | `004_applications_access.sql` | `applications` (WEB/NATIVE/SERVICE rules, service binding), `application_redirect_uris`, `application_credentials`, `application_tenant_access`, `application_user_assignments` |
| 5 | `005_api_catalog_grants.sql` | Global `api_resources` and `oauth_scopes`; tenant `application_resource_grants` and `application_scope_grants` |
| 6 | `006_sessions_tokens.sql` | `sso_sessions`, `application_sessions`, `authorization_codes` (60 s, S256), `refresh_token_families`, `refresh_tokens`, `logout_notifications` |
| 7 | `007_signing_and_platform_admin.sql` | `signing_keys` (RS256 ≥ 3072, 24 h publish lead), `key_rotation_events`, `platform_admin_assignments`, optional `admin_approvals` |
| 8 | `008_audit_events.sql` | Partitioned `auth_events`/`audit_events`, `audit_export_outbox`, partition functions, partitions through December 2027 |
| 9 | `009_constraints_and_rls.sql` | Actor FKs and metadata triggers; integrity triggers (redirect URIs, credentials, service binding, introspection client, session lifetimes); forced RLS on 16 tables |
| 10 | `010_functions_and_grants.sql` | `set_request_context`, `record_audit_event`, `record_auth_event`, `resolve_*` lookups, function ownership, all grants |
| 11 | `011_idp_client_credentials.sql` | Customer-owned Entra apps: client ID, auth method, Vault secret reference, observed credential status (ADR-036). First forward script. |
| 12 | `012_credential_limit_lock.sql` | The credential trigger locks the application `FOR UPDATE` (was `FOR SHARE`), so the two-active-credentials rule (ADR-025) holds when writers race. |
| 13 | `013_audit_search.sql` | `search_audit_events()`, `SECURITY DEFINER`, owned by `central_iam_audit_reader`: the admin API's only read path to audit events, with an active-admin guard, a 93-day window and page limits (ADR-037). Grants role membership, so it runs with a DBA-level connection, like `000`. |
| 15 | `015_sso_auth_time_source.sql` | `sso_sessions.auth_time_source`: how `auth_time` was established. `TOKEN_ISSUED` (the default) never satisfies `max_age` (SDD §5.3). |

**Applying scripts: `python -m app.ops.migrate`.** The runner keeps a checksummed history in `central_iam.schema_migrations` (created by `001`; append-only; no runtime access). On each run it applies only pending scripts and records each one as soon as it succeeds. It **refuses** if:
- a recorded script was edited (SHA-256 mismatch);
- a recorded script is missing from disk;
- a new script is numbered below one already applied, or two scripts share a number;
- the schema exists without any history.

A script that fails is rolled back and not recorded. Each script runs its own transaction; `000_roles.sql` needs a superuser/DBA, and the rest run as `central_iam_owner`.

Local workflow:
- `iam_api/scripts/apply_ddl.sh` runs the runner against the Compose database (incremental, safe to re-run) and enables the local runtime login.
- `iam_api/scripts/verify_ddl.sh` runs the security checks; `--fresh` runs them in a throwaway container.
- The integration tests build every database through the same runner.

Once any shared environment holds data, schema changes must be new forward scripts (`011_…` onward) using expand/contract for rolling deployments. Large indexes on live tables use `CREATE INDEX CONCURRENTLY` in separate non-transactional scripts.

## 12. Required validation before production

### DDL and migration validation
- Apply every DDL script (000–010) against the exact PostgreSQL major/minor version used in production.
- `iam_api/scripts/verify_ddl.sh --fresh` passes. This is the automated subset of the checks below.
- Run a clean install twice in isolated databases to verify repeatability.
- Verify all FK targets have matching unique constraints and migrations apply in order.
- Run schema linting and migration drift checks.
- Test partition creation, insert routing, runway alerting, archive, detach/drop and the missing-partition fail-closed behaviour.

### Security and tenant isolation
- Attempt cross-tenant SELECT/INSERT/UPDATE/DELETE on every tenant-scoped table as `central_iam_runtime`.
- Verify RLS is enabled and forced, and that the app never connects as owner or superuser.
- Verify missing or empty tenant context returns no rows and rejects writes.
- Verify runtime cannot write event/outbox tables directly and cannot spoof actor through function parameters.
- Verify home-realm-discovery lookup functions return only routing identifiers.
- Verify platform-global tables are reachable only through platform-admin services.
- Test object-level authorization and tenant ID tampering at the API level.

### Identity and token lifecycle
- Test the same human as a member in one tenant and a guest in another without membership leakage.
- Test a duplicate `(issuer, oid)`, issuer/`tid` mismatch, a second tenant claiming an existing issuer, and `sub` ≠ `oid` handling.
- Test denial for an inactive tenant, IdP, membership, application, tenant app access, assignment, API resource and scope.
- Test authorization-code replay (family revoked), expiry, redirect, PKCE, nonce and client mismatch.
- Test concurrent refresh rotation, replay detection, family revocation and rollback.
- Test SSO reuse, `prompt=none`, `max_age`, SSO-session expiry cascading to application sessions and refresh families.
- Test revocation workflows and back-channel logout delivery/retry.
- Test signing-key overlap, unknown `kid`, the compromise procedure and JWKS cache behaviour.
- Test `client_credentials` binding to the single service tenant and service principal.

### Audit and operations
- Verify every CRUD and security-sensitive action writes an audit event atomically, and that an audit failure rolls back the change.
- Simulate a SIEM outage and prove outbox retries without loss.
- Test backup restore, PITR, key-reference recovery, partition restore and disaster-recovery objectives.
- Load/soak test login, SSO reuse, token redemption, refresh, membership lookup and audit write rates.

## 13. Known design boundaries and residual decisions

1. Status and expiry rules across access, grants and assignments cannot be enforced by foreign keys alone. The authorization service checks them in one transaction, and revocation workflows invalidate sessions and families.
2. `app.tenant_id` and `app.actor_principal_id` are trusted application context, not cryptographic proof. RLS is defense in depth.
3. Partition maintenance, SIEM delivery and back-channel logout delivery require operational workers and runbooks beyond DDL.
4. Audit immutability against a database superuser requires external immutable storage, restricted DBA access and independent retention controls.
5. `admin_approvals` is optional. Remove it from the MVP if dual approval is not enabled.
6. Out of scope: tenant RBAC, tenant-delegated administration, local break-glass credentials, user profile management, SCIM, cross-tenant principal linking and ABAC.
7. Confirm `gen_random_uuid()` availability on the exact PostgreSQL distribution (built in from PostgreSQL 13).
8. Deprovisioning residual window without SCIM is bounded by the SSO absolute lifetime (ADR-020).

## 14. Service-principal and client-credentials model (ADR-026)

- A `SERVICE` application has `service_tenant_id` and `service_principal_id` (a principal with `principal_type = SERVICE`).
- The service principal holds an active `SERVICE` membership in that tenant. The application has exactly one active `application_tenant_access` row, for that tenant.
- Authentication is `private_key_jwt` or `tls_client_auth` only, with credentials in `application_credentials` (rotation overlap of two, revocation).
- Scopes come only from `application_scope_grants` for (service tenant, application, requested resource).
- Client credentials never create SSO/application sessions, ID tokens or refresh tokens.

## 15. Deliverables

- `iam_api/migrations/000_roles.sql` … `010_functions_and_grants.sql` — ordered PostgreSQL DDL baseline.
- `iam_api/tests/db/security_checks.sql` — automated database security and integrity checks.
- `iam_api/scripts/apply_ddl.sh`, `iam_api/scripts/verify_ddl.sh` — local apply and verification.
- `docs/03-Central-IAM-Database-Design-DDD-v3.0.md` — this specification.

**Production gate:** no production rollout until the DDL executes cleanly against the target PostgreSQL version, migrations are reviewed, tenant-isolation tests pass under the runtime role, token lifecycle concurrency tests pass, audit export/restore is proven, and all critical security findings are closed.
