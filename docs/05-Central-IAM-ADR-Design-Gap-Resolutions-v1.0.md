# Central Enterprise IAM — Architecture Decision Records: Design-Gap Resolutions

| Metadata | Value |
|---|---|
| Document ID | CEIAM-ADR |
| Version | 1.0 |
| Date | 28 November 2026 |
| Status | Accepted baseline for implementation; items marked **Verification gate** must be confirmed before the named sprint exits |
| Applies to | BRD v1.2, SDD v3.0, DDD v3.0, Blueprint v1.2 |

## Document control

This document is the canonical Architecture Decision Record (ADR) register for Central IAM. It records the decisions taken to close the design gaps found in the pre-implementation review of the v1.1/v2.1 package, together with the standards basis and consequences of each decision.

The decisions in this document have been applied to the BRD, SDD, DDD and Blueprint. Those documents remain authoritative for their own areas (see the documentation index). Where any document disagrees with an ADR, treat it as a documentation defect: stop, raise it, and correct both in the same change.

ADR numbering follows the original System Design register (ADR-001 to ADR-015). The Blueprint's earlier, differently numbered register is retired in favour of this one.

---

## 1. ADR register

| ADR | Decision | Status |
|---|---|---|
| ADR-001 | Modular monolith for initial release | Accepted |
| ADR-002 | Entra ID is initial upstream IdP | Accepted |
| ADR-003 | Central IAM issues its own API access tokens | Accepted |
| ADR-004 | APIs validate JWTs locally using cached JWKS | Accepted |
| ADR-005 | Global internal principal identity | Accepted |
| ADR-006 | Tenant membership is distinct from authentication | Accepted |
| ADR-007 | One global application registration; tenant access is separate | Accepted |
| ADR-008 | MVP authorization uses tenant membership and OAuth scopes; tenant RBAC deferred | Accepted |
| ADR-009 | PostgreSQL is durable source of truth; Redis is cache/ephemeral | Accepted |
| ADR-010 | Refresh tokens are opaque, digested, rotated and replay-protected | Accepted |
| ADR-011 | Private signing keys remain in Vault/KMS/HSM (Azure Key Vault HSM keys, ADR-039) | Accepted |
| ADR-012 | Entra Conditional Access performs MFA; Central IAM evaluates assurance | Accepted (refined by ADR-022) |
| ADR-013 | CRUD actor metadata plus append-only audit and durable export outbox | Accepted (refined by ADR-027) |
| ADR-014 | PostgreSQL RLS is defense in depth, not the only tenant boundary | Accepted |
| ADR-015 | Platform admin identity and assignments are separate from tenant membership | Accepted (refined by ADR-029) |
| ADR-016 | Two-level session model: SSO session + application session | Accepted |
| ADR-017 | Logout: OIDC RP-Initiated Logout + Back-Channel Logout; no front-channel logout | Accepted |
| ADR-018 | Entra integration: one platform multi-tenant Entra app, tenant-specific authority, certificate credential, upstream PKCE | Accepted |
| ADR-019 | External identity key is tenant-specific Entra v2.0 issuer + `oid`; one Entra directory maps to one Central IAM tenant | Accepted |
| ADR-020 | Membership provisioning modes: pre-provisioned (default) or JIT gated by Entra app-role assignment | Accepted |
| ADR-021 | Tenant resolution through home-realm discovery bound to the authorization transaction | Accepted |
| ADR-022 | Assurance levels derived from Conditional Access authentication context; policy result separate from level | Accepted — **Verification gate before Sprint 2 exit** |
| ADR-023 | API resources and scopes are platform-registered; tenants enable them through grants; RFC 8707 resource indicators | Accepted |
| ADR-024 | Token profiles: RS256, RFC 9068 `at+jwt`, single audience, defined lifetimes | Accepted |
| ADR-025 | Supported client types and client authentication methods | Accepted |
| ADR-026 | Service clients are tenant-bound and map to a dedicated service principal | Accepted |
| ADR-027 | Audit and authentication events are written through `SECURITY DEFINER` functions inside the business transaction | Accepted |
| ADR-028 | Event-partition runway, automation and fail-closed behaviour | Accepted |
| ADR-029 | Platform administration: platform tenant, admin API audience, online assignment check, step-up, bootstrap | Accepted |
| ADR-030 | Per-application user assignment (optional per tenant application access) | Accepted |
| ADR-031 | Token introspection and revocation scope | Accepted |
| ADR-032 | Discovery, issuer and authorization-response conventions | Accepted |
| ADR-033 | Explicitly deferred protocol hardening (DPoP, PAR, JAR, `offline_access`, user consent) | Accepted |
| ADR-034 | Single delivery roadmap (Blueprint) and single ADR register (this document) | Accepted |
| ADR-035 | Local-only development signer for admin tokens until the token service exists (Sprint 1–2) | Accepted |
| ADR-036 | Customer-owned Entra app registrations with a client secret held in Vault; Central IAM observes expiry and health | Accepted |
| ADR-037 | Admin audit search through a `SECURITY DEFINER` function owned by the audit-reader role | Accepted |
| ADR-038 | JWT/JOSE library: PyJWT for all parsing and verification; Key Vault–signed compact JWS (ADR-039); client-assertion profile | Accepted |
| ADR-039 | Azure Key Vault (with AKS Workload Identity) replaces HashiCorp Vault for secrets, signing keys and certificates | Accepted |
| ADR-040 | Rate limiting: Redis fixed-window counters per source IP and per client; protocol endpoints fail closed, the admin API fails open | Accepted |

---

## 2. Decisions

### ADR-016 — Two-level session model

**Context.** The BRD requires central SSO (BO-02, BR-008, journey 12.2). The previous design bound every session to one application and defined no Central IAM browser session, so a second application could not reuse authentication.

**Decision.**
- `sso_sessions` (tenant-scoped): one per browser login at Central IAM. Bound to tenant, principal, membership, upstream identity provider, authentication time and normalized assurance. Carries idle and absolute expiry and revocation state. Represented in the browser by a `__Host-` prefixed cookie (Secure, HttpOnly, SameSite=Lax, Path=/) on the Central IAM host. The cookie holds a 256-bit random value; only its SHA-256 digest is stored. The cookie value is rotated on every successful authentication and step-up (session-fixation defence).
- `application_sessions` (tenant-scoped, the former `sessions` table): one per application signed in under an SSO session. Bound to the SSO session, tenant, principal, membership and application. Refresh-token families belong to an application session.
- SSO reuse rule: an existing SSO session may satisfy a new authorization request only when the SSO session is active and unexpired, the tenant matches, the application has active tenant access (and assignment if required, ADR-030), and the request's assurance and freshness requirements (`max_age`, policy) are met. Otherwise Central IAM re-authenticates upstream or steps up.
- Supported OIDC parameters: `prompt=none` (returns `login_required`/`interaction_required` instead of showing UI), `prompt=login` (forces upstream re-authentication), `max_age`, `login_hint`.
- An application session can never outlive its SSO session. Revoking an SSO session revokes all of its application sessions and refresh-token families.

**Standards basis.** OpenID Connect Core 1.0 §3.1.2.1 (`prompt`, `max_age`) and §2 (`auth_time`); RFC 6265bis cookie prefixes; OWASP ASVS V3 (session management).

**Consequences.** DDD adds `sso_sessions` and renames `sessions` to `application_sessions`. `authorization_codes` reference the application session. The `sid` claim (ADR-024) identifies the SSO session.

### ADR-017 — Logout

**Decision.**
- **RP-Initiated Logout 1.0** at `/iam/logout`. Accept `id_token_hint` and/or `client_id`. `post_logout_redirect_uri` must exactly match a registered post-logout URI for that client; otherwise show a Central IAM "signed out" page (no open redirect). State-changing logout without a valid `id_token_hint` requires a CSRF-protected confirmation page.
- Logout scope: **global by default**. RP-initiated logout ends the SSO session and every application session under it.
- **Back-Channel Logout 1.0** for confidential web clients (BFFs) that register a `backchannel_logout_uri`. Central IAM sends a signed logout token (`typ: logout+jwt`; `iss`, `aud`, `iat`, `exp`, `jti`, `sid`, `sub`, `events` with `http://schemas.openid.net/event/backchannel-logout`; never `nonce`). Delivery is durable and asynchronous through a `logout_notifications` outbox with retries, using the same egress allowlist as federation traffic.
- **Front-channel logout is not supported.** Third-party cookie blocking makes it unreliable.
- Upstream Entra sign-out is optional per tenant policy and is never reported as guaranteed (FR-SES-007).
- Already-issued access tokens remain valid until expiry (at most 5 minutes by default). High-risk APIs use introspection (ADR-031).

**Standards basis.** OpenID Connect RP-Initiated Logout 1.0; OpenID Connect Back-Channel Logout 1.0.

### ADR-018 — Entra integration model

> **Amended by ADR-039:** custody is **Azure Key Vault** (with AKS Workload Identity), not HashiCorp Vault. Read "Vault" below as Azure Key Vault; see ADR-039 for reference formats and details.

**Decision.**
- The platform owns **one multi-tenant Entra application registration**. Each customer's Entra administrator grants admin consent, creating an enterprise application (service principal) in the customer directory. The customer keeps control of Conditional Access, user assignment and app-role assignment in their own directory.
- Central IAM always uses the **tenant-specific authority** `https://login.microsoftonline.com/{tid}/v2.0` from the tenant's `identity_providers` record, never `common` or `organizations`. Metadata and JWKS come only from that preconfigured authority.
- Central IAM authenticates to Entra as a **confidential client using a certificate credential** (private key in Vault, signing through Vault). Client secrets are not used.
- The upstream request uses Authorization Code + **PKCE S256**, `state`, `nonce` and `response_mode=query`. A Central IAM transaction cookie (`__Host-`, SameSite=Lax) binds the callback to the browser that started it (login-CSRF and session-swap defence).
- Per-tenant `identity_providers` stores `tid`, the exact expected issuer, the allowed claim configuration and the tenant's Conditional Access authentication-context mapping (ADR-022).

**Standards basis.** RFC 9700 §2.1 (PKCE for confidential clients) and §4.4 (mix-up); Microsoft identity platform multi-tenant application and certificate-credential guidance.

**Consequences.** Onboarding a tenant needs customer admin consent. Credential rotation is one platform certificate rotation, not one secret per customer. FR-IDP-002's "client credentials" are the platform credential plus per-tenant configuration.

### ADR-019 — External identity key and directory-to-tenant mapping

**Context.** In Entra, `sub` is pairwise per application registration, while `oid` is the immutable object identifier of the user within a directory. Keying on `sub`, or on email or UPN, risks duplicate principals or account takeover (the "nOAuth" class of issues).

**Decision.**
- For the Entra adapter, the external identity key is **(issuer, `oid`)**, where issuer is the exact tenant-specific v2.0 issuer containing `tid`. The `tid` claim must equal the configured directory. `sub` may be stored for diagnostics but is never used for lookup.
- In the MVP, **one Entra directory (`tid`) belongs to exactly one Central IAM tenant.** An issuer is unique across active identity-provider records platform-wide. Sharing a directory across tenants needs a future ADR.
- Cross-tenant or cross-provider **linking of principals is not supported in the MVP** (FR-PRI-005). Each (issuer, `oid`) resolves to one principal.
- **Changing a tenant's directory** (added in Sprint 1). An IdP's directory ID can change only while no identities are linked to it. Otherwise, switch directories in three steps:
  1. Create a new IdP for the new directory; it starts `PENDING`.
  2. Pre-provision members against it with `identity_provider_id`.
  3. Activate it with `replace_active: true`. In one transaction this makes it `ACTIVE`, makes the old IdP `DISABLED` and revokes the old IdP's sessions, so the tenant always keeps exactly one active IdP.

  Users of the new directory are new principals, because principals are never linked across directories. For the platform tenant this is the only way to leave the active IdP, since it can never be disabled outright.
- **B2B guests.** A guest authenticates in the host directory and receives a host-directory `oid`, so it maps naturally to a principal and membership in the host tenant. Guest access is allowed only if the tenant policy sets `allow_guest_users=true` (default `false`). Guests are detected through the Entra `acct` optional claim (`1` = guest); if the claim is absent, the user is treated as a guest for policy purposes (fail closed).
- `email`, `preferred_username` and `name` are display attributes only. Central IAM never asserts `email_verified=true` for Entra-sourced email. Integration guidance requires relying parties to key on `sub`.

### ADR-020 — Membership provisioning

**Decision.** Each tenant policy selects one membership mode:

| Mode | Behaviour |
|---|---|
| `PREPROVISIONED` (default) | A platform administrator creates the principal, the external identity (issuer + `oid`) and the membership before first sign-in, individually or by bulk import through the admin API. Unknown users are denied. |
| `JIT_APP_ROLE` | On first successful sign-in from the tenant's directory, Central IAM creates the principal, external identity and membership only if the ID token's `roles` claim contains the configured app-role value (for example `CentralIAM.User`). The customer must enable "Assignment required" on the enterprise application. The role is re-checked on every upstream authentication; if it is missing, the membership is suspended and access denied. |

- Authentication alone never creates a membership in `PREPROVISIONED` mode (SDD §4.4).
- **Deprovisioning residual window.** Without SCIM, a user disabled in Entra keeps a valid Central IAM membership until their next upstream authentication. The window is bounded by the SSO-session absolute lifetime (ADR-024), because refresh can never extend beyond it. SCIM remains a later capability.
- All membership creation, suspension and JIT events are audited.

**Verification gate (Sprint 2).** Confirm in a test directory that the `roles` claim is emitted in the v2.0 ID token for the multi-tenant application when users or groups are assigned to the app role.

### ADR-021 — Tenant resolution (home-realm discovery)

**Decision.** At `/iam/authorize`, Central IAM resolves the tenant in this order. Every source is only a routing hint until the upstream token proves it:
1. An existing valid SSO session cookie (ADR-016), if it satisfies the request.
2. A `tenant_hint` request parameter (the tenant's public `tenant_key`) supplied by an approved integration.
3. The domain of `login_hint`, matched against **verified** `tenant_domains`.
4. Otherwise, a Central IAM organization-selection page asking for a work email or organization key, resolved through verified domains.

The resolved tenant is stored in the server-side authorization transaction. After the callback, the ID token's issuer and `tid` must match that tenant's identity provider, so a manipulated hint can only route a user to a directory where they must still authenticate and hold a membership. Unknown tenants, unverified domains and inactive tenants get a generic error page without revealing tenant configuration (BRD 12.3).

### ADR-022 — Authentication assurance

**Decision.**
- Central IAM derives a normalized **assurance level** from validated upstream evidence: `UNKNOWN` < `SINGLE_FACTOR` < `MFA` < `PHISHING_RESISTANT_MFA`.
- **Primary evidence:** the Conditional Access authentication-context claim (`acrs`). Each tenant's IdP record maps configured context IDs (for example `c1` = MFA, `c2` = phishing-resistant strength) to levels. The customer creates Conditional Access policies that target those contexts. To request a level, Central IAM sends the Entra `claims` request parameter asking for the context.
- **Secondary evidence:** `amr` values, only where the mapping is documented and verified.
- Anything not positively proven is `UNKNOWN`. `UNKNOWN` never satisfies `MFA` or higher.
- **Policy evaluation** compares the level and freshness with the tenant/application requirement and returns `SATISFIED`, `NOT_SATISFIED` or `UNKNOWN`. Only `SATISFIED` allows the request; the others trigger a step-up request or a denial.
- **Freshness** uses validated `auth_time` when present. When Central IAM forced re-authentication (`prompt=login` or `max_age=0`) and the upstream ID token's `iat` falls within the transaction window, the transaction completion time is used as the authentication time.

**Verification gate (before Sprint 2 exit).** In a test Entra directory, confirm which of `acrs`, `amr` and `auth_time` appear in the v2.0 ID token issued to the multi-tenant application, with and without the `claims` parameter. Record the confirmed mapping table in SDD §5. If `acrs` is not emitted in the ID token, the fallback is the documented `amr` mapping; if neither can be confirmed, MFA-required tenants cannot be onboarded until it is resolved.

### ADR-023 — Platform-registered API resources and resource indicators

**Context.** Tenant-owned API resources with globally unique audiences forced a shared multi-tenant API to register one audience per tenant.

**Decision.**
- `api_resources` and `oauth_scopes` are **global, platform-registered** records. The audience is globally unique. A scope belongs to exactly one resource.
- Tenants enable resources for an application through tenant-scoped `application_resource_grants` and `application_scope_grants`, which require active `application_tenant_access`.
- The access token always carries `tenant_id`. A shared API enforces tenant and object authorization from that claim (FR-AUTHZ-005).
- Clients name the target API using the **RFC 8707 `resource` parameter**. `/iam/authorize` may carry one or more `resource` values. Each `/iam/token` request yields an access token for **exactly one** resource; if more than one was authorized, the token request must name one. Requested scopes must all belong to that resource.
- OIDC scopes (`openid`, `profile`, `email`) are protocol scopes, not API scopes. `offline_access` is not supported (ADR-033).
- A tenant-specific API deployment is simply a separately registered resource with its own audience.

### ADR-024 — Token profiles and lifetimes

> **Amended by ADR-039:** custody is **Azure Key Vault** (with AKS Workload Identity), not HashiCorp Vault. Read "Vault" below as Azure Key Vault; see ADR-039 for reference formats and details.

**Decision.**
- **Signing.** RS256 with 3072-bit RSA keys held in Vault (transit). RS256 is mandatory for OIDC interoperability. The algorithm allowlist is exactly `RS256`; additional algorithms (for example ES256) need an ADR.
- **Access token (RFC 9068).** Header `typ: at+jwt`, `alg`, `kid`. Claims: `iss`, `sub`, `aud` (a single string), `client_id`, `tenant_id`, `scope`, `iat`, `exp`, `jti`. Human tokens also carry `auth_time`, `acr` (the normalized level as `urn:central-iam:assurance:<level>`) and `sid`. Service tokens omit `auth_time`, `acr` and `sid`. There is no `token_use` claim: resource servers reject any token whose `typ` is not `at+jwt`.
- **ID token.** Header `typ: JWT`. Claims: `iss`, `sub`, `aud` (= `client_id`), `iat`, `exp`, `auth_time` (always included), `nonce`, `acr`, `sid`, plus `name`, `preferred_username` or `email` only when `profile`/`email` was requested. There is no `email_verified` assertion for Entra-sourced email.
- **Subject type:** `public`. `sub` is the internal principal UUID for every client.
- **Clock skew:** ±60 seconds maximum.

| Artifact | Default | Platform maximum |
|---|---|---|
| OIDC authorization transaction (Redis) | 10 min | 10 min |
| Authorization code | 60 s | 60 s |
| Access token | 5 min | 15 min |
| ID token | 5 min | 5 min |
| SSO session idle / absolute | 2 h / 12 h | 8 h / 24 h |
| Application session | Bound to SSO session | Bound to SSO session |
| Refresh token idle / family absolute | 2 h / = SSO absolute | 8 h / 24 h; NATIVE apps up to 7 days with an approved application policy |
| Service (client-credentials) access token | 5 min | 15 min |

Tenant policy may shorten but never lengthen platform maximums. Clients cannot request longer lifetimes (FR-TOK-010).

- **Key rotation.** Planned rotation every 90 days. Publish the new key in JWKS at least 24 hours before first use. Keep a retired key in JWKS for at least the maximum token lifetime + the JWKS cache maximum age + clock skew (24 hours recommended). The JWKS response sets `Cache-Control: max-age=300`. On compromise, stop signing immediately, remove the key from JWKS and revoke SSO sessions per the incident runbook. The residual exposure is the JWKS cache age plus access-token lifetime.

### ADR-025 — Client types and client authentication

| Application type | Client type | Allowed grants | Client authentication |
|---|---|---|---|
| `WEB` (server-side app / BFF) | Confidential | `authorization_code`, `refresh_token` | `private_key_jwt` (preferred), `tls_client_auth`, or `client_secret_basic` |
| `NATIVE` (desktop/mobile) | Public | `authorization_code`, `refresh_token` | `none` + PKCE; redirect URIs per RFC 8252 (claimed HTTPS, private-use reverse-domain scheme, or loopback IP with variable port) |
| `SERVICE` | Confidential | `client_credentials` only | `private_key_jwt` or `tls_client_auth` only |
| Browser SPA | **Not supported as a public client in the MVP** | — | SPAs must use a BFF (`WEB`) |

- PKCE S256 is required for **every** authorization-code client, including confidential ones; `plain` is rejected.
- `private_key_jwt` (RFC 7523). Client public keys are registered as a static JWKS (no `jwks_uri` fetching in the MVP, which removes an SSRF path). The assertion `aud` must be exactly the Central IAM issuer identifier. Assertions must have `exp` no more than 5 minutes after `iat`, and `jti` values are cached in Redis until expiry to reject replay.
- `client_secret_basic`. High-entropy secrets generated by Central IAM and shown once. Only an HMAC-SHA-256 digest is stored, keyed by a Vault-held key. At most two active secrets (for rotation), each expiring in no more than 12 months.
- Credentials are stored in `application_credentials`, which supports overlap during rotation and revocation (FR-M2M-005).

### ADR-026 — Service clients

**Decision.**
- A `SERVICE` application is bound to **exactly one tenant** (`applications.service_tenant_id`) and **one dedicated service principal** (`principal_type = SERVICE`) with an active `SERVICE` membership in that tenant. The tenant comes from the client registration, never from a request parameter.
- Token request: `grant_type=client_credentials`, client authentication per ADR-025, and a required `resource`. Issued scopes are the intersection of the requested scopes and the approved scope grants for (tenant, application, resource).
- The token has `sub` = service principal ID and `tenant_id` = the bound tenant. No ID token, refresh token, SSO session or application session is created.
- Cross-tenant platform services are out of the MVP.

### ADR-027 — Audit writes through `SECURITY DEFINER` functions

**Context.** Audit rows must commit atomically with the business change, but runtime must not hold direct write privileges on audit tables. A single transaction runs as a single database role.

**Decision.**
- `central_iam.record_audit_event(...)` and `central_iam.record_auth_event(...)` are `SECURITY DEFINER` functions owned by the `NOLOGIN` role `central_iam_audit_writer`, with `SET search_path = pg_catalog, central_iam`.
- They read the actor and tenant from the transaction-local `app.actor_principal_id` and `app.tenant_id`; the caller cannot pass an actor ID. They reject actor types `SYSTEM` and `MIGRATION` when called by the runtime role. They insert the event and its `audit_export_outbox` row in the caller's transaction.
- `central_iam_runtime` has `EXECUTE` on these functions and **no** `INSERT`, `UPDATE`, `DELETE` or `TRUNCATE` on event or outbox tables.
- If the function fails, the business transaction rolls back (fail closed).

### ADR-028 — Event-partition runway

**Decision.**
- The baseline must provide monthly `auth_events` and `audit_events` partitions covering **at least the next 12 months** at go-live. `008_audit_events.sql` creates them through December 2027 (399 days of runway as of 28 November 2026).
- A partition-maintenance job keeps at least 3 months of future partitions. It runs `central_iam.ensure_event_partitions(3)` daily as `central_iam_partition_manager`. An alert fires when `event_partition_runway_days()` drops below 60; a critical alert fires below 30. **The job is not needed for local development. It must be running before the first shared environment.**
- There is no default partition. A missing partition fails closed: the event write and its business transaction are rejected. This is acceptable only because of the runway above.
- Before a partition is detached, every outbox row referencing it must be `DELIVERED`, with delivery proof retained, and then removed.

### ADR-029 — Platform administration

**Decision.**
- **Platform tenant.** A reserved tenant (`tenant_key = platform`) holds the platform operator's own Entra directory. Platform administrators are principals with an active membership in the platform tenant **and** an active `platform_admin_assignments` row.
- **Admin console.** A registered `WEB` (BFF) client in the platform tenant.
- **Admin API resource.** The admin API is a registered resource with audience `https://<iam-host>/iam/api` and scopes `admin.read`, `admin.write`, `audit.read`.
- **Online authorization.** Every admin API request validates the access token, then re-checks the caller's `platform_admin_assignments` in the database. Tokens alone never authorize administration, so revoking an assignment takes effect immediately.
- **Fixed roles**, with the permission matrix kept in code and documented in SDD §13.3:
  - `PLATFORM_ADMIN`: tenant, application and grant administration.
  - `SECURITY_ADMIN`: IdP trust, signing keys, revocation and incident actions.
  - `AUDITOR`: read-only audit.
  - No role can assign itself; assignment changes require `PLATFORM_ADMIN` + `SECURITY_ADMIN` separation per SDD §13.3.
- **Step-up.** All admin access requires assurance ≥ `MFA`. High-impact operations require `auth_time` within the last 15 minutes. These are key compromise response, IdP trust changes, platform-admin assignment changes, tenant suspension and tenant-wide revocation.
- **Bootstrap.** A one-time Kubernetes Job (`python -m app.ops.bootstrap`) creates, in one transaction, the platform tenant, its tenant policy, its Entra IdP record, and for each initial administrator a principal, external identity (platform `tid` + `oid`), membership and role assignments.
  - It runs as `central_iam_migrator`, the only role allowed to record `SYSTEM` audit actors. Every created object is audited with `actor_reference = bootstrap:<release>`.
  - It refuses to run if a platform tenant or any active platform-admin assignment exists.
  - **Outside local it requires at least two different administrators, with `PLATFORM_ADMIN` and `SECURITY_ADMIN` held by different people.** An assignment needs an approver other than its proposer and its recipient, so with a single bootstrapped admin no second admin could ever be approved. Locally, one admin is allowed.
  - *Amended during Sprint 1:* the original text created one admin and added the second through the admin API. That deadlocks under the approval rule, so the bootstrap now creates the initial set directly.

### ADR-030 — Per-application user assignment

**Context.** With one platform Entra application, customer directories cannot restrict users per downstream application. MVP authorization otherwise lets every tenant member use every application enabled for the tenant.

**Decision.**
- `application_tenant_access.assignment_required` (default `false`).
- When it is `true`, a member may use the application only if an active `application_user_assignments` row exists for (tenant, application, membership).
- Assignments are managed through the admin API and audited.
- They are checked at authorization, at SSO reuse and at every refresh.
- This is not RBAC: it carries no roles or permissions.

### ADR-031 — Introspection and revocation

**Decision.**
- `/iam/revoke` (RFC 7009) accepts refresh tokens and revokes the whole family. Access tokens return `unsupported_token_type`, because they are not stored and expire within 5 minutes.
- `/iam/introspect` (RFC 7662) is available **only** to confidential clients registered as the introspection client of an API resource. It returns `active=true` only if the token is valid, its `aud` is that resource, and its SSO session (`sid`), membership, tenant application access and application assignment are still active. This is the "online check" for high-risk APIs.
- Introspection is rate-limited. Normal API requests must not call it.

### ADR-032 — Discovery, issuer and response conventions

**Decision.**
- The issuer is `https://<iam-host>/iam` exactly, with no trailing slash.
- OIDC discovery is served at `/iam/.well-known/openid-configuration`. RFC 8414 metadata is also served at `/.well-known/oauth-authorization-server/iam` (path-insertion form) with identical content.
- Authorization responses include the `iss` parameter (RFC 9207), and metadata advertises `authorization_response_iss_parameter_supported: true`.
- Metadata advertises exactly what is implemented:
  - `response_types_supported: ["code"]`
  - `response_modes_supported: ["query"]`
  - `grant_types_supported`: `authorization_code`, `refresh_token`, `client_credentials`
  - `code_challenge_methods_supported: ["S256"]`
  - `id_token_signing_alg_values_supported: ["RS256"]`
  - `subject_types_supported: ["public"]`
  - `token_endpoint_auth_methods_supported`: `private_key_jwt`, `tls_client_auth`, `client_secret_basic`, `none`
  - `backchannel_logout_supported` and `backchannel_logout_session_supported` set to `true`
  - `request_parameter_supported: false`
  - endpoints: `end_session_endpoint`, `revocation_endpoint`, `introspection_endpoint`, `userinfo_endpoint`
- UserInfo (`/iam/userinfo`) is in the MVP. It returns `sub` and the claims allowed by the granted OIDC scopes, and accepts only access tokens issued with `openid`.

### ADR-033 — Explicitly deferred hardening

| Capability | MVP decision | Rationale / compensating control |
|---|---|---|
| DPoP (RFC 9449) / sender-constrained tokens | Deferred | Refresh-token rotation with replay detection (permitted by RFC 9700 §4.14); BFF keeps tokens server-side; 5-minute access tokens |
| PAR (RFC 9126), JAR (RFC 9101) | Deferred | Exact redirect matching, PKCE, small parameter set; revisit for FAPI-grade clients |
| `offline_access` | Not supported | Refresh is bounded by the SSO-session absolute lifetime, which bounds the deprovisioning window (ADR-020) |
| End-user consent screens | Not supported | First-party enterprise applications; platform-admin approval of tenant application access and grants is the consent record |
| Front-channel logout | Not supported | ADR-017 |
| Public browser SPA clients | Not supported | ADR-025 (BFF required) |
| Dynamic client registration | Not supported | Platform-admin registration only |

### ADR-034 — Single roadmap and single register

The Blueprint's sprint plan (§20) is the only delivery roadmap. The BRD's delivery phases and the SDD's implementation roadmap now refer to it. This document is the only ADR register.

### ADR-035 — Local-only development signer (Sprint 1–2)

**Context.** The admin API (Sprint 1) needs Central IAM access tokens, but the token service with Vault signing arrives in Sprint 3.

**Decision.**
- The service validates admin tokens through the production path only: `AccessTokenValidator` with keys from `central_iam.signing_keys` (status `PUBLISHED`/`ACTIVE`/`RETIRING`, RS256, RSA ≥ 3072). There is no development code path in `app/`.
- A separate CLI, `iam_api/devtools/dev_token.py`, which is not in the `app` package or the image:
  - generates an RSA-3072 key, keeps the private key in git-ignored `.dev-keys/` (mode 0600), and registers only the public JWK with `key_reference = 'dev-local:<kid>'`;
  - mints short-lived `at+jwt` admin tokens with that key.
- Keys with the `dev-local:` prefix are trusted **only** when `ENVIRONMENT=local`; elsewhere the resolver ignores them and logs a warning. The CLI refuses to run outside local, and refuses to replace an ACTIVE key that isn't a dev key.
- JWT library: PyJWT (`pyjwt[crypto]`), **provisional** until the Sprint 1 library review (ADR register §3). Validation is limited to a small, tested wrapper (`app/security/tokens.py`), so replacing the library is contained.

**Consequences.** Sprint 3 replaces the CLI with the token service and Vault keys, and no admin API code changes. The `dev-local:` rule must stay until the CLI is removed.

### ADR-036 — Customer-owned Entra app registrations and client secrets

> **Amended by ADR-039:** custody is **Azure Key Vault** (with AKS Workload Identity), not HashiCorp Vault. Read "Vault" below as Azure Key Vault; see ADR-039 for reference formats and details.

**Context.** A client team provided its own Entra app registration (client ID and client secret) instead of consenting to the platform's multi-tenant app (ADR-018), and certificate authentication is not available to them. The client rotates the secret on its own schedule (for example every 30 days, but it varies per client), and an administrator writes the new value into Vault. Central IAM is not told when that happens. An expired or wrong secret would stop every user of that tenant from signing in.

**Decision.**
- Each identity provider has `app_ownership`:
  - `PLATFORM_APP`: the platform multi-tenant app, ADR-018, unchanged.
  - `CUSTOMER_APP`: a registration in the customer's directory. It carries the customer's `entra_client_id`, its `client_auth_method` (`CLIENT_SECRET`, or `CERTIFICATE` where a customer allows it) and a `client_secret_reference`.
- **Vault is the source of truth for both the secret and its expiry.** The reference is `vault:<path>`. That Vault secret has two fields, which the administrator maintains together on every rotation: `client_secret` and `expires_at` (ISO-8601).
- **Central IAM never stores, logs or returns the secret value.** The admin API accepts only a reference. Its format is strict, so a pasted raw secret is rejected and never echoed back. `env:<VAR>` references are allowed only with `ENVIRONMENT=local`.
- **Central IAM observes the credential rather than being told** (built with the Vault client in Sprint 2):
  1. It caches the secret value for at most 5 minutes. If Entra rejects the secret (`invalid_client`, AADSTS7000215/7000222), it re-reads Vault once and retries, so an in-place rotation is picked up automatically.
  2. A daily health check per `CUSTOMER_APP` IdP reads `expires_at` from Vault and authenticates to Entra with the app's own credentials (client-credentials request, no user). It records `credential_status` (`UNKNOWN`, `OK`, `EXPIRING` within 30 days, `EXPIRED`, `INVALID`, `ERROR`), `credential_expires_at`, `credential_checked_at` and a non-secret `credential_check_code`.
  3. Alerts fire at 30, 14, 7 and 1 days before expiry and immediately on `INVALID`, `EXPIRED` or `ERROR`. `GET /iam/api/v1/admin/identity-provider-credentials/attention` lists every IdP needing action across tenants.
- An IdP whose credential was last observed as `EXPIRED` or `INVALID` cannot be activated. Changing the client ID or the reference resets the observed state to `UNKNOWN`.
- **Recommended rotation procedure (client team and administrator):**
  1. Create a new secret on the Entra app registration.
  2. Write it to Vault with its `expires_at`, overwriting the previous value.
  3. Wait at least 10 minutes, the cache lifetime plus margin.
  4. Delete the old secret in Entra.

  This needs no change in Central IAM and causes no downtime.

**Consequences.**
- Rotation scheduling stays with each client; Central IAM enforces no interval.
- Nothing can prevent an outage if nobody rotates an expiring secret, but Central IAM warns from 30 days out and names the tenant.
- Migration `011` adds the columns. The Vault client, cache, retry, health-check job and alerts are Sprint 2 deliverables.

### ADR-037 — Admin audit search through a function owned by the audit reader

**Context.** The admin API must offer audit search to every platform role (SDD §13.3, Blueprint §9.4). But audit readers are separate least-privilege identities (SDD §10.4), the runtime role has no access to event tables (ADR-027), and the API connects only as `central_iam_runtime`. A second database login inside the API would break the single-runtime-role rule; granting the runtime `SELECT` on event tables would let any runtime code path read every tenant's audit trail.

**Decision.**
- Audit search uses one function, `central_iam.search_audit_events(...)`: `STABLE`, `SECURITY DEFINER`, owned by the `NOLOGIN` role `central_iam_audit_reader`, with `search_path` pinned. Its query is fixed (no dynamic SQL) and returns an allowlisted set of columns. Before/after state is already redacted when written (ADR-027).
- The runtime role gets `EXECUTE` on this function only. It still has no privilege on event tables. `PUBLIC` has none.
- Guards inside the function (defence in depth; the API also requires `audit.read` and an online admin check, ADR-029):
  - the transaction's actor must hold an **ACTIVE, unexpired platform-admin assignment**, otherwise `insufficient_privilege`;
  - a time window is required, at most **93 days**, so queries stay within a few monthly partitions;
  - page size is 1–200, with keyset paging on (`occurred_at`, `id`) newest first.
- **Every search is itself audited** (`audit.search`, with its filters) in the same transaction, so reading the audit trail leaves a trail.
- Migration `013` adds the function. It makes `central_iam_owner` a member of `central_iam_audit_reader` (needed to hand over ownership, as `000` does for the writer and resolver) and lets the reader see platform-admin assignments for the guard. Because it changes role membership, **`013` runs with a DBA-level connection**, like `000`.

**Consequences.** Auditors use the admin API without a second credential, and the runtime gains no table access to audit data. SIEM and export tooling keep using the `central_iam_audit_reader` login. Searching authentication events (`auth_events`) needs a similar function later.

### ADR-038 — JWT/JOSE library and token profiles (Sprint 1 library review)

> **Amended by ADR-039:** custody is **Azure Key Vault** (with AKS Workload Identity), not HashiCorp Vault. Read "Vault" below as Azure Key Vault; see ADR-039 for reference formats and details.

**Context.** The Sprint 1 exit gate requires the OAuth/OIDC library choice to be reviewed against ADR-024, ADR-025 and ADR-032. The service already uses PyJWT for access-token validation. Private signing keys live in Vault transit (ADR-024), which no JWT library can sign with directly.

**Review (PyJWT 2.15.1 with `cryptography` 50.0.2, 29 November 2026).** Hostile tokens were built with the raw JWS API, as an attacker would build them, and decoded with the service's settings:

| Attack or edge case | Result |
|---|---|
| `alg: none`; HS256 signed with the RSA public key (algorithm confusion) | Rejected (explicit `algorithms=["RS256"]`; PyJWT also refuses a PEM as an HMAC secret) |
| `aud` as a list, even one containing our audience | Rejected (`strict_aud`) |
| `iss` as a list, a prefix or a suffix of the issuer (CVE-2024-53861 class) | Rejected |
| Unknown `crit` extension; RFC 7797 `b64: false` | Rejected |
| `nbf` in the future; expired beyond the 60 s skew | Rejected |
| Float or string `exp`/`iat` | Float `exp` passes the library, rejected by the service's integer check |
| Duplicate JSON member names | The library takes the last value; the service now **rejects duplicates** in header and payload, so no two parsers can read one token differently (RFC 7515 §4) |

These are pinned as library-contract tests (`tests/unit/test_jwt_library_contract.py`), so an upgrade that changes any of them fails the quality gate. `pip-audit` in the gate covers published vulnerabilities.

**Decision.**
- **PyJWT (`pyjwt[crypto]` ≥ 2.15.1) does all JWT parsing and verification**, for access tokens, client assertions, ID-token hints and logout tokens. No hand-written JOSE parsing.
- **Verification profile for tokens Central IAM issues** (already implemented): header checks before any key lookup (`alg` exactly RS256; `typ` `at+jwt`; no `jku`, `x5u`, `jwk` or `x5c`; duplicate members rejected); key chosen only by `kid` from Central IAM's own key table, with one refresh for an unknown `kid`; `strict_aud`; required claims; 60 s skew; integer timestamps; lifetime at most 15 minutes.
- **Signing (Sprint 2, token service).** The service builds the compact JWS itself, with a header fixed in code (`alg` RS256, `typ`, `kid` of the ACTIVE key) and a payload serialized with fixed JSON settings. Vault transit signs the signing input (`hash_algorithm=sha2-256`, `signature_algorithm=pkcs1v15`, `marshaling_algorithm=jws`). **Every issued token is then verified with PyJWT against the active public key before it is returned**, failing closed. Building the signing input is serialization only; nothing is parsed by hand.
- **Client-assertion profile (`private_key_jwt`, RFC 7523, Sprint 2).** ADR-024's "exactly RS256" covers tokens Central IAM **issues**. For client assertions:
  - accepted algorithms are RS256/384/512, PS256/384/512 and ES256/384/512, matching the key types accepted at registration; if the registered JWK has an `alg`, only that algorithm;
  - the key is chosen by `kid` among the application's ACTIVE `PUBLIC_JWK` credentials only; token-supplied keys are rejected;
  - `iss` = `sub` = `client_id`; `aud` is exactly the issuer string (`strict_aud`; lists are rejected, per ADR-025);
  - `exp` is required, and `exp − iat` ≤ 300 s;
  - `jti` is required and recorded in Redis until expiry. Reuse is rejected, and **Redis being unavailable rejects the assertion** (fail closed);
  - duplicate JSON members are rejected, as for access tokens.

**Consequences.** One library, with a tested contract, for everything that parses tokens. Signing stays inside Vault, with every token self-checked before release. The client-assertion rules above are binding for the Sprint 2 token endpoint.

### ADR-039 — Azure Key Vault replaces HashiCorp Vault

**Context.** ADR-011, ADR-018, ADR-024, ADR-036 and ADR-038 placed secrets, the token-signing key, the HMAC keys and the platform Entra certificate in HashiCorp Vault. Central IAM will run on **Azure Kubernetes Service (AKS)** and already depends on Microsoft Entra ID. Azure Key Vault provides the same custody with a platform-native identity (no credential to store), HSM-backed non-exportable keys, native secret expiry and certificate auto-renewal. Decided 29 November 2026, before any Vault client code was written.

**Decision.**
- **Azure Key Vault (Premium, HSM-backed keys)** holds every secret, key and certificate that ADR-011/018/024/036/038 assigned to HashiCorp Vault. Wherever earlier documents say "Vault", read **Azure Key Vault**; this ADR wins where they differ.
- **Authentication.** On AKS, **Workload Identity** (a federated managed identity per service). No client secrets, certificates or tokens for Key Vault are stored anywhere. Outside `local`, only workload or managed identity is accepted. Locally, a developer's `az login` (or a local-only service principal) reaches a **dev Key Vault** in a development subscription; `env:` references and the dev signer (ADR-035) keep working without Azure.
- **Access model.** Azure RBAC on each vault, least privilege per workload: the API reads secrets and **signs** with keys (it cannot export keys or read other secrets' metadata beyond what it is granted); administrators write secrets and rotate keys. Vault firewall plus private endpoint in shared environments.
- **Reference formats** (stored in PostgreSQL; never the values):
  - secret: `akv:<vault-name>/<secret-name>`, for example `akv:kv-ciam-dev/tenant-acme-entra`;
  - signing key: `akv-key:<vault-name>/<key-name>/<version>`, pinning the exact key version a `signing_keys` row represents;
  - vault names must be in the configured allowlist (`KEY_VAULT_NAMES`); others are refused.
- **Customer-app client secrets (amends ADR-036).** One Key Vault secret per customer app: the **value is the client secret** and the secret's **native expiry date (`exp`) is the expiry**, so there is no separate `expires_at` field. Rotation adds a new version under the same name, with its expiry; Central IAM reads the latest enabled version. The 5-minute cache, the single re-read on Entra `invalid_client`, the daily health check and the 30/14/7/1-day alerts are unchanged. Key Vault "near expiry" events (Event Grid) may additionally page the operations team.
- **Token signing (amends ADR-024, ADR-038).** RSA-HSM 3072-bit keys, non-exportable. A rotation creates a new key version; its public JWK is registered in `signing_keys` with an `akv-key:` reference. Signing calls the Key Vault **sign** operation with algorithm RS256 over the SHA-256 digest of the JWS signing input; the service then verifies each token with PyJWT before returning it (fail closed), as ADR-038 requires.
- **Throughput check (before Sprint 3 exit).** Key Vault limits sign operations per vault, lower for 3072-bit HSM keys. Before Sprint 3 exit, compare the documented limits with the expected peak token rate (issues + refreshes). If too low: Azure Managed HSM, or one signing vault per region with the same key material policy. Record the result here.
- **HMAC keys and the platform Entra certificate.** HMAC keys are Key Vault secrets loaded into memory at start-up (and on rotation), for example through the AKS Secrets Store CSI driver into `CLIENT_SECRET_HMAC_KEYS`. The platform Entra app credential is a Key Vault **certificate** with automatic renewal.
- **Libraries.** Microsoft's official `azure-identity`, `azure-keyvault-secrets` and `azure-keyvault-keys` (async clients); no hand-written Key Vault REST calls.

**Consequences.** No secret-store credential to protect; HSM custody for signing keys; native expiry for customer secrets. Central IAM becomes Azure-specific for key custody: the secret store and signer stay behind two small interfaces so this could change again. Local development needs either no Azure at all (`env:` and the dev signer) or a dev Key Vault. Migration `014` replaces `vault:` with `akv:` in the identity-provider secret-reference check.

---

### ADR-040 — Rate limiting

**Context.** The Blueprint (Sprint 2) and SDD §14 require rate limits on public protocol endpoints and the admin API, per client and per source IP, but no limits, algorithm or Redis-failure behaviour were decided (SDD §16 says only "according to policy").

**Decision.**
- **Algorithm.** Fixed one-minute windows in Redis: an atomic `INCR` + `EXPIRE` (one Lua script) per key. Keys hold a SHA-256 of the IP or client identifier, never the raw value. Redis stays the only shared store; there is no in-process fallback, so every replica sees the same counts.
- **Source IP** is `request.client.host` after `ProxyHeadersMiddleware`, which trusts `X-Forwarded-For` only from `TRUSTED_PROXIES`. A browser can't spoof it.
- **Default limits (per minute, configurable):**

| Endpoint group | Per source IP | Per client |
|---|---|---|
| `/iam/authorize`, `/iam/authorize/organization` | 60 | 1200 (the `client_id` query value; counted only when the IP is under its limit) |
| `/iam/callback/*` | 60 | — (the client is inside the transaction) |
| Admin API `/iam/api/v1/admin/*` | 600 | 3000 (the validated token's `client_id`) |
| `/iam/token`, `/iam/introspect` | Sprint 3, same mechanism | Sprint 3 |

- **Response.** `429` with `Retry-After` (seconds to the next window). Browser endpoints get the generic sign-in error page, never a redirect (the client isn't validated yet). The admin API gets problem+json `RATE_LIMITED`. A warning is logged with the group and limit type only, never the IP or client ID.
- **Redis unavailable.** Protocol endpoints **fail closed** with `503`: they need Redis for the authorization transaction anyway (SDD §16). The admin API **fails open** and logs an error: every admin request is still authenticated and authorized online against PostgreSQL (ADR-029), and the admin API is the recovery path during an incident.
- Health and JWKS endpoints are not limited here; the ingress protects them.

**Consequences.** A per-client limit can be exhausted by traffic for that client from many IPs; the per-client limits are deliberately high and sit behind the per-IP limits. Limits are settings (`RATE_LIMIT_*`), so environments can tune them without a code change.

## 3. Pre-implementation verification gates

| Gate | Owner | Must pass before |
|---|---|---|
| Entra ID-token claims (`acrs`, `amr`, `auth_time`, `acct`, `roles`) confirmed in a test directory for the multi-tenant application (ADR-020, ADR-022) | Identity engineering | Sprint 2 exit |
| DDL baseline 000–010 matches DDD v3.0 (DDD §11) | Database engineering | Sprint 0 exit. **Passed 28 November 2026** |
| Database roles, grants and `SECURITY DEFINER` audit functions verified under the runtime role (ADR-027) | Database + security | Sprint 0 exit. **Passed** (`verify_ddl.sh`, 58 checks) |
| Partition runway ≥ 12 months (ADR-028) | Database engineering | Sprint 0 exit. **Passed** (399 days) |
| Partition maintenance job and runway alerts running (ADR-028) | Platform operations | Before the first shared environment |
| OAuth/OIDC library selection reviewed against ADR-024/025/032 (RS256, `at+jwt`, `private_key_jwt` audience rule, RFC 9207, back-channel logout) | Security architecture | Sprint 1 exit. **Passed 29 November 2026** (ADR-038) |
