# Central Enterprise IAM — System Design Document

**Document:** System Design Document (SDD)  
**Version:** 3.0  
**Date:** 28 November 2026  
**Status:** Canonical architecture baseline aligned with BRD v1.2, Database Design v3.0 and ADR register v1.0  
**Product:** Central Enterprise Identity and Access Management (Central IAM)  
**Initial identity provider:** Microsoft Entra ID  
**Deployment model:** Self-hosted Kubernetes  
**Application stack:** Python / FastAPI, PostgreSQL, Redis  
**Key custody:** Vault / KMS / HSM  
**Database contract:** `docs/03-Central-IAM-Database-Design-DDD-v3.0.md` and the DDL in `iam_api/migrations/`  
**Decision register:** `docs/05-Central-IAM-ADR-Design-Gap-Resolutions-v1.0.md`

> Revision 3.0 closes the pre-implementation design gaps recorded in `docs/05-Central-IAM-ADR-Design-Gap-Resolutions-v1.0.md` (ADR-016 to ADR-034). The changes:
> - two-level SSO sessions and logout;
> - the Entra integration model and identity key (`oid`);
> - membership provisioning and home-realm discovery;
> - assurance mapping;
> - platform-registered API resources with RFC 8707;
> - concrete token profiles and lifetimes;
> - client types and authentication;
> - tenant-bound service clients;
> - audit write path;
> - platform-admin authentication and bootstrap;
> - per-application assignment;
> - introspection.
>
> Revision 2.1 aligned the OIDC ID-token contract, administration boundary, API path hierarchy and database artifact paths.
>
> This document supersedes the earlier v1.0 visual system design and v1.1 design amendments. Where earlier diagrams or descriptions conflict with this version, this version is authoritative. The architecture is a production-oriented design baseline; production approval remains subject to protocol, security, database, load, recovery and operational validation.

---

> **Key custody (ADR-039, 29 November 2026):** secrets, signing keys and certificates are held in **Azure Key Vault** (Premium, HSM-backed) with AKS Workload Identity. Where this document says "Vault" or "Vault transit", read Azure Key Vault and its key **sign** operation.

## 1. Executive summary

Central IAM is a multi-tenant identity federation and authorization service. It sits between enterprise applications and external identity providers, initially Microsoft Entra ID.

Central IAM:

1. Registers an application once at the platform level.
2. Enables that application for selected tenants through an explicit tenant-access grant.
3. Redirects users to the tenant's trusted Entra ID configuration.
4. Validates the upstream OIDC response and authentication evidence.
5. Maps the external identity to a stable global internal principal.
6. Verifies active tenant membership and application/API scope grants.
7. Creates a Central IAM session and issues Central IAM tokens.
8. Provides trusted JWKS so APIs can validate access tokens locally.
9. Records authentication and administrative activity with attributable actors and durable audit delivery.

Central IAM does not initially replace Entra as the MFA engine. Entra Conditional Access and authentication strengths perform the MFA challenge. Central IAM interprets validated assurance evidence and enforces its own tenant/application policy.

### 1.1 Confirmed architecture decisions

| Concern | Decision |
|---|---|
| Architecture style | Modular monolith first |
| Backend | Python / FastAPI |
| Database | PostgreSQL |
| Cache / ephemeral coordination | Redis |
| Initial upstream IdP | Microsoft Entra ID |
| Tenant model | Shared Central IAM deployment, isolated tenant context |
| Internal identity | Global stable `principals.id` |
| External identity | Tenant-specific Entra v2.0 issuer + immutable `oid`; one Entra directory per Central IAM tenant (ADR-019) |
| Entra integration | One platform multi-tenant Entra app, tenant-specific authority, certificate credential, upstream PKCE (ADR-018) |
| Membership provisioning | `PREPROVISIONED` (default) or `JIT_APP_ROLE` per tenant policy (ADR-020) |
| Application registration | One global application/client registration |
| Tenant application access | `application_tenant_access` per tenant/application, optional per-user assignment (ADR-030) |
| API resources | Platform-registered global resources and scopes; tenant enablement through grants; RFC 8707 `resource` (ADR-023) |
| MVP authorization | Active tenant + active app access + active membership (+ assignment) + approved resource/scope grants + assurance |
| Tenant RBAC | Deferred; do not create or require `roles`, `role_scopes`, `membership_roles` in MVP |
| Sessions | SSO session (browser, Central IAM cookie) → application session → refresh families (ADR-016) |
| Logout | RP-Initiated Logout + Back-Channel Logout; no front-channel (ADR-017) |
| Platform administration | Platform tenant + `platform_admin_assignments`, online check per request (ADR-029) |
| Access token | RFC 9068 `at+jwt`, RS256, single audience, 5-minute default (ADR-024) |
| API validation | Local JWT validation with cached trusted JWKS; introspection only for high-risk APIs (ADR-031) |
| Refresh token | Opaque, high-entropy, rotated, stored as keyed digest, bounded by SSO-session absolute lifetime |
| Client types | `WEB` (confidential BFF), `NATIVE` (public + PKCE), `SERVICE` (tenant-bound); no public SPA (ADR-025, ADR-026) |
| Durable state | PostgreSQL |
| Private signing keys | Vault/KMS/HSM only |
| Audit | Append-only PostgreSQL events + transactional export outbox + SIEM/archive |
| Database tenant isolation | Tenant-aware constraints and RLS defense in depth |

### 1.2 What Central IAM is not

- It is not a general-purpose user directory or HR system.
- It does not use email address or UPN as the primary identity key.
- It does not pass Entra access tokens directly to internal APIs by default.
- It does not require every API request to call Central IAM.
- It does not include full tenant RBAC in the MVP.
- It does not store private signing keys, raw passwords, raw refresh tokens or raw authorization codes in PostgreSQL.
- It does not allow a browser to choose arbitrary tenant IdP metadata, issuer or JWKS URLs.

---

## 2. System context and trust boundaries

```mermaid
flowchart LR
  subgraph People["Actors"]
    USER["Enterprise user"]
    TADMIN["Future tenant administrator (deferred from MVP)"]
    PADMIN["Platform administrator"]
    SECOPS["Security operations"]
  end

  subgraph External["External trusted systems"]
    ENTRA["Microsoft Entra ID"]
    VAULT["Vault / KMS / HSM"]
    SIEM["SIEM / immutable archive"]
  end

  subgraph IAM["Central IAM trust boundary"]
    EDGE["WAF / Ingress"]
    API["FastAPI protocol and admin APIs"]
    FED["Federation adapter"]
    AUTHZ["Tenant and scope authorization"]
    TOKEN["Token / session service"]
    AUDIT["Audit and event service"]
    PG[("PostgreSQL")]
    REDIS[("Redis")]
  end

  subgraph Estate["Application estate"]
    BFF["Web application / BFF"]
    SPA["Native client (public SPAs use a BFF)"]
    SERVICE["Service client"]
    RESOURCE["Protected APIs"]
    DATA["Tenant application data"]
  end

  USER --> BFF
  USER --> SPA
  BFF --> EDGE
  SPA --> EDGE
  SERVICE --> EDGE
  EDGE --> API
  API <--> FED
  FED <--> ENTRA
  API --> AUTHZ
  AUTHZ <--> PG
  TOKEN <--> PG
  TOKEN <--> REDIS
  TOKEN <--> VAULT
  API --> AUDIT
  AUDIT --> PG
  AUDIT --> SIEM
  BFF --> RESOURCE
  SPA --> RESOURCE
  SERVICE --> RESOURCE
  RESOURCE --> DATA
  RESOURCE -. "cached JWKS" .-> API
  TADMIN --> EDGE
  PADMIN --> EDGE
  SECOPS --> SIEM
```

### 2.1 Trust rules

| Boundary | Trust basis | Required validation |
|---|---|---|
| Application → Central IAM | Registered OAuth client | Client ID, client authentication method, exact redirect URI, grant type, PKCE, state and nonce |
| Central IAM → Entra | Preconfigured tenant IdP record; platform certificate credential | Tenant-specific authority, exact issuer, trusted discovery/JWKS origin, signature, audience, `tid`, `oid`, nonce, upstream PKCE, time claims |
| User → tenant context | Home-realm discovery (ADR-021) | Tenant active, application enabled for tenant, tenant bound to transaction and proven by upstream issuer/`tid` |
| Central IAM → API | Central IAM signing keys and issuer | Signature (RS256), issuer, audience, `typ: at+jwt`, time claims, tenant, scopes |
| Central IAM → Vault/KMS | Workload identity and key policy | Service identity, key reference, operation permissions, key state |
| Central IAM → SIEM | Approved export destination | Authenticated transport, durable retry, delivery tracking |
| Admin → administrative APIs | Strong authenticated admin identity | Platform/tenant assignment, tenant boundary, operation permission, audit |

Network location alone does not create trust. Every boundary must authenticate the caller, constrain allowed operations and validate the data crossing it.

---

## 3. Application registration and multi-tenant access

This is a foundational design decision.

### 3.1 One global application registration

An application is registered once in Central IAM and receives one globally unique `client_id`. The application registration stores protocol-level configuration such as application type, allowed grant types, client authentication method and redirect URIs.

A tenant does not receive a separate client registration merely because it uses the application.

```mermaid
flowchart TB
  APP["Global application registration<br/>One client_id"]
  REDIRECTS["application_redirect_uris<br/>Exact URI allowlist"]
  ACCESS["application_tenant_access"]
  A["Tenant A<br/>Entra IdP + memberships + policies"]
  B["Tenant B<br/>Entra IdP + memberships + policies"]
  C["Tenant C<br/>Entra IdP + memberships + policies"]

  APP --> REDIRECTS
  APP --> ACCESS
  ACCESS --> A
  ACCESS --> B
  ACCESS --> C
```

### 3.2 Tenant access is a separate authorization decision

`application_tenant_access` contains the tenant/application relationship and lifecycle state:

- `PENDING`
- `ACTIVE`
- `SUSPENDED`
- `REVOKED`
- `EXPIRED`

The record also tracks grant time, grantor, approver, expiry and revocation metadata.

A global `client_id` is not sufficient to authorize a tenant. Every authorization and refresh decision must check:

1. Global application is `ACTIVE`.
2. Tenant is `ACTIVE`.
3. The matching `application_tenant_access` row is `ACTIVE` and not expired.
4. Tenant IdP is trusted and `ACTIVE`.
5. User's internal principal is `ACTIVE`.
6. Tenant membership is `ACTIVE` and not expired.
7. If `assignment_required` is set on the tenant access, an active application user assignment exists (ADR-030).
8. API resource is active.
9. Application-resource grant is approved.
10. Requested scope grants are approved and active.
11. Tenant policy and authentication-assurance requirements are satisfied.

The same checks apply to SSO-session reuse and to every refresh-token redemption.

### 3.3 Redirect URI governance

Redirect URIs are application-level configuration in `application_redirect_uris`.

- Match exact registered URIs; do not use broad wildcard matching.
- Use HTTPS outside explicitly controlled local development.
- Validate URI type and flow.
- Do not accept arbitrary callback URLs from browser input.
- Changes to redirect URIs are privileged, versioned and audited.
- Post-logout redirect URIs (`POST_LOGOUT` type) are separately registered and exactly matched.
- `NATIVE` clients follow RFC 8252: claimed HTTPS, private-use reverse-domain scheme, or loopback IP literal (`127.0.0.1`/`[::1]`) with the port ignored at match time. `localhost` is not accepted.
- Fragments and wildcards are rejected at registration.

### 3.4 Tenant onboarding and application enablement

Recommended workflow:

1. Platform administrator creates tenant in `PROVISIONING`.
2. Customer Entra administrator grants admin consent to the platform multi-tenant Entra application (ADR-018) and, for `JIT_APP_ROLE`, enables "Assignment required" and assigns the app role.
3. Customer creates the Conditional Access policies that target the agreed authentication contexts (ADR-022).
4. Configure and validate the tenant's IdP record: `tid`, exact issuer, authority, assurance context map.
5. Verify tenant domain ownership for home-realm discovery.
6. Activate the tenant policy (membership mode, guest policy, minimum assurance, session limits).
7. Register or select the global application.
8. Create a `PENDING` tenant application-access request, apply platform approval and activate it. Set `assignment_required` if needed.
9. Create the tenant resource and scope grants for the platform-registered API resources.
10. Pre-provision memberships (`PREPROVISIONED` mode) by Entra `oid`.
11. Enable the tenant after security/configuration checks.
12. Test sign-in, SSO reuse, membership, assignment, token audience, API authorization and logout.

For MVP, approval can be performed by a platform administrator. A dedicated dual-control workflow using `admin_approvals` is optional and should only be enabled if required by the operating policy.

---

## 4. End-to-end authentication flow

The preferred user flow is OpenID Connect Authorization Code with PKCE S256. A web application should preferably use a Backend-for-Frontend (BFF), keeping tokens server-side.

```mermaid
sequenceDiagram
  autonumber
  actor User
  participant App as App / BFF
  participant IAM as Central IAM
  participant DB as PostgreSQL
  participant Redis as Redis
  participant Entra as Microsoft Entra ID
  participant KMS as Vault / KMS

  User->>App: Open application
  App->>IAM: /authorize + client_id + redirect_uri + state + nonce + PKCE S256 + scope + resource (+ tenant_hint/login_hint)
  IAM->>DB: Validate global application, redirect URI, grant type and resources
  DB-->>IAM: Active application configuration
  alt Valid SSO session cookie satisfies request (ADR-016)
    IAM->>DB: Re-check tenant, access, membership, assignment, grants, assurance/freshness
  else No reusable SSO session
    IAM->>IAM: Home-realm discovery (ADR-021)
    IAM->>DB: Check tenant + application_tenant_access + IdP
    DB-->>IAM: Active tenant access and trusted Entra configuration
    IAM->>Redis: Store short-lived transaction (tenant, client request, upstream PKCE verifier, nonce)
    IAM-->>User: Set __Host- transaction cookie; redirect to tenant-specific Entra authority
    User->>Entra: Authenticate
    Entra->>Entra: Apply Conditional Access / MFA / authentication context
    Entra-->>User: Return authorization response
    User->>IAM: Callback with code + state (transaction cookie)
    IAM->>Redis: Validate cookie binding and consume transaction once
    IAM->>Entra: Redeem code with certificate client assertion + PKCE verifier
    Entra-->>IAM: ID token
    IAM->>IAM: Validate signature, issuer, tid, audience, nonce, time claims; read oid
    IAM->>IAM: Derive assurance level (ADR-022)
    IAM->>DB: Resolve (issuer, oid) → principal; membership per tenant mode (ADR-020)
    IAM->>DB: Check assignment, resource and scope grants; evaluate policy
    IAM->>DB: Create/rotate SSO session; audit auth event
  end
  IAM->>DB: Create application session + authorization code digest (60 s)
  IAM-->>App: code + state + iss to registered redirect URI
  App->>IAM: POST /token: code + PKCE verifier + client authentication (+ resource)
  IAM->>DB: Atomically consume code; re-check status; create refresh family (if allowed)
  IAM->>KMS: Sign ID token and access token (RS256)
  KMS-->>IAM: Signatures
  IAM-->>App: ID token (when openid) + access token (one audience) + refresh token (if issued)
  App-->>User: Establish secure application session
```

Tokens are signed only at the token endpoint, never at the upstream callback. The authorization code carries no token material.

### 4.1 Request validation

At `/iam/authorize`, Central IAM validates:

- `client_id` exists and application is active and not `SERVICE`.
- `response_type=code`, with `response_mode` absent or `query`.
- `redirect_uri` exactly matches a registered `LOGIN` URI. If the client or redirect URI is invalid, show an error page and never redirect.
- `code_challenge` is present and `code_challenge_method=S256`, for every client.
- `state` is present (at most 512 characters).
- `nonce` is present when `openid` is requested.
- `scope` contains only OIDC protocol scopes and scopes of the requested resources. `offline_access` is rejected.
- `resource` values (RFC 8707) are absolute URIs of active, platform-registered resources without fragments.
- `prompt` ∈ {`none`, `login`} if present. `max_age` is a non-negative integer.
- Tenant context is resolved through home-realm discovery and bound to the transaction.
- Tenant and application access are active.

Errors that occur after client and redirect validation are returned to the redirect URI with `error`, `state` and `iss` (RFC 9207).

The authorization transaction lives at most 10 minutes and is single-use. It is stored in Redis with a strict TTL and bound to the browser by a `__Host-` transaction cookie. Redis is never the durable session or refresh-token store.

### 4.2 Tenant resolution (home-realm discovery, ADR-021)

Central IAM resolves the tenant in this order:
1. A valid SSO session that satisfies the request.
2. The `tenant_hint` parameter (public `tenant_key`) from an approved integration.
3. The `login_hint` domain matched against **verified** tenant domains.
4. A Central IAM organization-selection page (work email or organization key).

The tenant is stored in the server-side transaction. After the callback, the ID token issuer and `tid` must equal the tenant's configured IdP. A hint is therefore only routing: a manipulated hint can only send the user to a directory where they must still authenticate and hold a membership. Unknown, unverified or inactive tenants receive a generic error that does not reveal configuration.

A tenant ID in a query string, header, cookie or JSON field is never proof of membership.

### 4.3 Entra integration and response validation (ADR-018, ADR-019)

Integration model:
- One platform-owned multi-tenant Entra application registration, consented by each customer directory.
- Central IAM always uses the tenant-specific authority `https://login.microsoftonline.com/{tid}/v2.0` from the IdP record. `common` and `organizations` are never used.
- Central IAM authenticates to Entra with a certificate-based client assertion signed through Vault, and sends PKCE S256, `state` and `nonce` upstream.
- **Customer-owned app registrations (ADR-036).** A tenant may instead sign in through its own Entra app with a client secret. The secret and its `expires_at` live in Vault; Central IAM stores only the reference. It re-reads Vault on `invalid_client` and runs a daily health check that alerts before expiry.
- Upstream metadata and JWKS are fetched only from the configured authority through the egress allowlist, cached with bounded refresh. An unknown `kid` triggers one refresh.

Central IAM validates at minimum:

- ID-token signature using keys from the configured authority; algorithm allowlisted (RS256).
- Issuer exactly equals the configured tenant-specific issuer.
- `tid` equals the configured directory ID.
- Audience equals the platform Entra application (client) ID.
- `exp`, `nbf` and `iat` within ±60 s skew.
- Nonce matches the transaction; state matched and the transaction consumed once.
- `oid` is present. The external identity key is **(issuer, `oid`)**. `sub` is pairwise per Entra application and is never used for lookup.
- Guest status from the `acct` optional claim (`1` = guest; absent ⇒ treated as guest). Guests are allowed only if tenant policy `allow_guest_users=true`.
- No token-provided `jku`, `x5u`, discovery or JWKS URL is trusted.

Email, UPN and display name are display attributes only. Accounts are never linked by them, and Central IAM never asserts `email_verified` for Entra-sourced email.

### 4.4 Principal and membership resolution (ADR-020)

Central IAM maps (issuer, `oid`) to a global internal `principals.id` through `external_identities`. One directory belongs to one tenant, and cross-tenant principal linking is not supported in the MVP. A person who is a member in one tenant and a guest in another therefore has two principals.

The tenant policy `membership_mode` decides what happens when no membership exists:

| Mode | Behaviour |
|---|---|
| `PREPROVISIONED` (default) | Memberships are created in advance by platform administrators by Entra `oid` (single or bulk import). A user with no active membership is denied. |
| `JIT_APP_ROLE` | If the ID token `roles` claim contains the tenant's configured app role, Central IAM creates the principal, external identity and membership (`source = JIT`) and audits it. The role is re-checked on every upstream authentication. If it is missing, the membership is suspended and access denied. The customer must set "Assignment required" on the enterprise application. |

Authentication alone never creates a membership outside `JIT_APP_ROLE`. Without SCIM, a user disabled in Entra keeps access until their next upstream authentication. That window is bounded by the SSO-session absolute lifetime, because refresh cannot extend past it.

---

## 5. Authentication assurance and MFA

Entra performs MFA and Conditional Access for the initial release. Central IAM evaluates the evidence and decides whether it satisfies the tenant/application policy.

### 5.1 Assurance evidence

Potential evidence includes:

- `amr`
- `acr`
- `auth_time`
- Entra authentication context / `acrs`
- Provider-specific authentication strength/context information

These claims must be interpreted using documented Entra semantics and tenant-specific configuration. Do not infer MFA from a successful login alone.

### 5.2 Assurance level and policy result (ADR-022)

Central IAM derives two separate values.

**Assurance level** from validated evidence: `UNKNOWN` < `SINGLE_FACTOR` < `MFA` < `PHISHING_RESISTANT_MFA`.
- Primary evidence is the Conditional Access authentication-context claim `acrs`. Each IdP record holds an `assurance_context_map` (for example `c1` → `MFA`, `c2` → `PHISHING_RESISTANT_MFA`), and the customer's Conditional Access policies target those contexts. To request a level, Central IAM sends the Entra `claims` request parameter for the required context.
- Secondary evidence is `amr`, used only where the mapping is documented and verified.
- Anything not positively proven is `UNKNOWN`.

**Policy result** from comparing the level and freshness with the tenant/application requirement: `SATISFIED`, `NOT_SATISFIED` or `UNKNOWN`. Only `SATISFIED` permits the request. `NOT_SATISFIED` and `UNKNOWN` trigger step-up or denial. `UNKNOWN` never satisfies an MFA requirement.

The level is exposed downstream as `acr` = `urn:central-iam:assurance:<level>` in ID and access tokens.

**Verification gate (before Sprint 2 exit).** In a test Entra directory, confirm which of `acrs`, `amr`, `auth_time`, `acct` and `roles` appear in the v2.0 ID token for the multi-tenant application. Record the confirmed mapping table here. If neither `acrs` nor a verified `amr` mapping is available, tenants that require MFA cannot be onboarded until this is resolved.

### 5.3 Freshness and step-up

- Freshness uses validated `auth_time` when present. When Central IAM forced re-authentication (`prompt=login` or `max_age=0` upstream) and the upstream ID token `iat` falls within the transaction window, the transaction completion time is the authentication time.
- Whenever a request with `max_age` (or `prompt=login`) goes upstream, Central IAM sends `prompt=login` to Entra, so the completion time can serve as the authentication time.
- Each SSO session records how its `auth_time` was established (`auth_time_source`, DDD): `UPSTREAM_CLAIM` (validated `auth_time` claim), `FORCED_REAUTH` (the rule above) or `TOKEN_ISSUED` (only the upstream `iat` is known; Entra may have reused its own older session). **A `TOKEN_ISSUED` time never satisfies `max_age` or a freshness policy**: such a request re-authenticates upstream. If the upstream `auth_time` claim itself is older than the request's `max_age`, the sign-in is refused (`stale_authentication`).
- Client `max_age` and tenant/application freshness policy are enforced against the SSO session's authentication time. When freshness or level is insufficient, Central IAM re-authenticates upstream with the required authentication context instead of reusing the SSO session.
- Step-up updates the SSO session's assurance and authentication time and rotates the SSO cookie.

Store authentication metadata needed for policy and investigation, not raw upstream tokens or credentials. The `sso_sessions` record keeps `authn_context`, `amr`, `acr`, `assurance_level` and `auth_time`.

---

## 6. Authorization model

Authentication answers "who is this principal?" Authorization answers "may this principal use this application, API and operation in this tenant?"

### 6.1 MVP authorization decision

The MVP does not implement tenant RBAC. Authorization uses the following checks:

```mermaid
flowchart TD
  START["Incoming authorization request"]
  TENANT["Tenant ACTIVE?"]
  APP["Global application ACTIVE?"]
  ACCESS["application_tenant_access ACTIVE and not expired?"]
  IDP["Tenant IdP trusted and ACTIVE?"]
  PRINCIPAL["Principal ACTIVE?"]
  MEMBER["Tenant membership ACTIVE and not expired?"]
  ASSIGN["Assignment required? If so, active user assignment?"]
  RESOURCE["API resource ACTIVE?"]
  APPGRANT["Application-resource grant APPROVED?"]
  SCOPE["Requested scope grant APPROVED and active?"]
  POLICY["Tenant policy and assurance satisfied?"]
  ALLOW["Issue token for approved audience/scopes"]
  DENY["Deny; record security event"]

  START --> TENANT
  TENANT -->|Yes| APP
  TENANT -->|No| DENY
  APP -->|Yes| ACCESS
  APP -->|No| DENY
  ACCESS -->|Yes| IDP
  ACCESS -->|No| DENY
  IDP -->|Yes| PRINCIPAL
  IDP -->|No| DENY
  PRINCIPAL -->|Yes| MEMBER
  PRINCIPAL -->|No| DENY
  MEMBER -->|Yes| ASSIGN
  MEMBER -->|No| DENY
  ASSIGN -->|Yes / not required| RESOURCE
  ASSIGN -->|No| DENY
  RESOURCE -->|Yes| APPGRANT
  RESOURCE -->|No| DENY
  APPGRANT -->|Yes| SCOPE
  APPGRANT -->|No| DENY
  SCOPE -->|Yes| POLICY
  SCOPE -->|No| DENY
  POLICY -->|Yes| ALLOW
  POLICY -->|No| DENY
```

### 6.2 API resource and scope model (ADR-023)

- `api_resources` is a **global, platform-registered** catalog of protected APIs with globally unique audience URIs. One shared multi-tenant API is one resource.
- `oauth_scopes` defines scopes belonging to exactly one resource.
- `application_resource_grants` (tenant-scoped) approves a tenant-enabled application's access to a resource for that tenant.
- `application_scope_grants` (tenant-scoped) grants individual scopes under that approved resource grant.
- Clients name the target API with the RFC 8707 `resource` parameter. Authorize may carry several resources; each token request yields an access token for exactly one resource, and all requested scopes must belong to it.
- Access tokens always carry `tenant_id`. Shared APIs enforce tenant and object authorization from that claim.

A grant for one resource cannot authorize a scope of another resource, and a grant in one tenant cannot authorize another tenant. Composite foreign keys preserve both rules.

### 6.2.1 Per-application user assignment (ADR-030)

If `application_tenant_access.assignment_required` is true, only members with an active `application_user_assignments` row may use the application in that tenant. Assignment is checked at authorization, at SSO reuse and at every refresh. It is a membership allowlist, not RBAC.

### 6.3 Object-level authorization remains mandatory

A valid scope does not automatically authorize every object.

For example, `invoice:read` may authorize the API operation, but the API must still verify that the requested invoice belongs to the tenant and that the principal is allowed to view that invoice.

APIs must enforce:
- Tenant claim matches the resource tenant.
- Audience matches the API.
- Required scope is present.
- Object belongs to the tenant.
- Resource-specific business authorization passes.

### 6.4 Future RBAC

The module boundaries should allow future role-based authorization, but the MVP must not depend on `roles`, `role_scopes` or `membership_roles`. When RBAC is introduced, it should compose with—not replace—tenant membership, application access and API audience/scope checks.

---

## 7. Token architecture

Central IAM issues its own tokens. Upstream Entra tokens are used to establish identity and assurance, not forwarded to internal APIs by default.

### 7.1 Token types

| Token | Purpose | API acceptance |
|---|---|---|
| ID token | Communicate authentication result to the registered OIDC client when `openid` is requested | Client validates it; never accept as API access token |
| Access token | Authorize calls to a specific API audience | Accept only after full validation |
| Refresh token | Obtain new access tokens | Never send to resource APIs |
| Authorization code | One-time code redeemed by client | Never use as bearer token |
| Central IAM SSO cookie (`__Host-iam_sso`) | Maintain the Central IAM SSO session on the IAM host | Never sent to applications or APIs |
| Back-channel logout token (`typ: logout+jwt`) | Notify a BFF that an SSO session ended | Never accept as access or ID token |
| Application session cookie | Maintain BFF/browser session | Not an API bearer token |

### 7.2 OIDC ID-token profile

When the authorization request includes the `openid` scope and the configured OIDC flow succeeds, Central IAM issues an ID token to the registered OIDC client as required by OpenID Connect Core.

The ID token is distinct from the API access token:

ID-token contract (ADR-024):

- Header: `alg: RS256`, `typ: JWT`, `kid`.
- `iss` is the exact canonical Central IAM issuer: `https://iam.example.com/iam` (environment-specific in deployment).
- `sub` is the stable internal principal UUID (subject type `public`).
- `aud` is the registered OIDC client ID (a single value).
- `iat`, `exp` (5 minutes) and `auth_time` (always included).
- `nonce` equals the authorization request nonce.
- `acr` = `urn:central-iam:assurance:<level>`. `sid` = the SSO session identifier, used for back-channel logout.
- `name`, `preferred_username` and `email` only when `profile`/`email` scopes are granted. There is no `email_verified` assertion for Entra-sourced email.
- No raw Entra claims (for example `oid`, `tid`, `roles`) are copied into Central IAM tokens.

Clients validate signature, `iss`, `aud`, `exp`, `iat` (±60 s skew), `nonce` and, when they sent `max_age`, `auth_time`.

### 7.3 Access-token profile (RFC 9068)

Header and claims:

```json
{ "alg": "RS256", "typ": "at+jwt", "kid": "2026-11-a" }
```

```json
{
  "iss": "https://iam.example.com/iam",
  "sub": "stable-internal-principal-uuid",
  "aud": "https://invoices.api.example.com",
  "client_id": "registered-client-id",
  "tenant_id": "tenant-uuid",
  "scope": "invoice:read invoice:write",
  "iat": 1789999700,
  "exp": 1790000000,
  "jti": "unique-token-id",
  "auth_time": 1789999000,
  "acr": "urn:central-iam:assurance:mfa",
  "sid": "sso-session-public-id"
}
```

- `aud` is always a **single string**, the one resource requested for this token.
- Service (client-credentials) tokens have `sub` = service principal ID and omit `auth_time`, `acr` and `sid`.
- There is no custom `token_use` claim. The `typ: at+jwt` header separates access tokens from ID tokens and logout tokens.

### 7.3.1 Lifetimes (ADR-024)

| Artifact | Default | Platform maximum |
|---|---|---|
| Authorization transaction | 10 min | 10 min |
| Authorization code | 60 s | 60 s |
| Access token | 5 min | 15 min |
| ID token | 5 min | 5 min |
| SSO session idle / absolute | 2 h / 12 h | 8 h / 24 h |
| Refresh token idle / family absolute | 2 h / = SSO absolute | 8 h / 24 h (NATIVE up to 7 days with an approved application policy) |
| Service access token | 5 min | 15 min |

Tenant policy may shorten but never lengthen platform maximums. Clients cannot extend lifetimes.

### 7.4 Access-token validation

Every API must validate:

1. Signature using the allowlisted algorithm (RS256) and a `kid` from the trusted JWKS.
2. Trusted issuer exactly.
3. Exact API audience (single string equal to the API's registered audience).
4. `exp`, `nbf` where present, and clock skew of at most 60 s.
5. Header `typ` is exactly `at+jwt`; reject ID tokens, logout tokens and any other type.
6. `sub`, `tenant_id`, client identity and required scopes.
7. Any required authentication assurance/freshness claims.
8. Resource/object-level tenant authorization.

If `kid` is unknown, refresh the trusted JWKS cache once. If the key remains unknown, reject. Never skip signature validation. Never fetch keys from a token-supplied URL.

A shared, versioned FastAPI/Python validation library is recommended. The API itself remains responsible for its own authorization checks even if an API gateway performs validation as defense in depth.

### 7.5 Key management and JWKS

- Use Vault/KMS/HSM for private-key custody and signing operations.
- PostgreSQL stores key metadata, public JWK and external key references only.
- Publish public keys through JWKS with unique `kid`; JWKS responses set `Cache-Control: max-age=300`.
- Algorithm: RS256 with 3072-bit RSA keys (Vault transit). The allowlist is exactly `RS256`; `none` and any other algorithm are rejected.
- Planned rotation every 90 days. Publish the new public key at least 24 hours before signing with it.
- Retain a retired public key for at least the maximum token lifetime + JWKS cache age + clock skew (24 hours recommended).
- On compromise: stop signing with the key, remove it from JWKS immediately, activate a pre-published standby key, and revoke SSO sessions per the incident runbook. Residual exposure is the JWKS cache age plus access-token lifetime.
- The platform Entra certificate credential and the refresh-token/client-secret HMAC keys are also Vault-held, versioned and rotated under the same runbook.

### 7.6 Lifetime basis

The defaults in §7.3.1 are the approved starting values. Change them only through tenant policy within platform maximums, or through an ADR for platform maximums, after threat modelling and load testing.

---

## 8. Session and refresh-token lifecycle

PostgreSQL is the durable source of truth for sessions and refresh-token families. Redis may accelerate lookups or coordinate transient operations, but must not be the only copy of session/revocation state.

### 8.1 Two-level session model (ADR-016)

| Level | Bound to | Browser representation |
|---|---|---|
| **SSO session** (`sso_sessions`) | Tenant, principal, membership, identity provider, `auth_time`, assurance level, idle/absolute expiry, revocation state, public `sid` | `__Host-iam_sso` cookie: Secure, HttpOnly, SameSite=Lax, Path=/, 256-bit random value; only its SHA-256 digest is stored |
| **Application session** (`application_sessions`) | SSO session, tenant, principal, membership, application, expiry ≤ SSO absolute expiry | None (the application keeps its own BFF session) |
| **Refresh-token family** | Application session, application, resource and scope set | Held by the client |

Rules:
- The SSO cookie value is rotated on every authentication and step-up (session-fixation defence).
- **SSO reuse.** A new authorization request may reuse the SSO session only if:
  - the session is active and within both idle and absolute expiry;
  - the tenant matches;
  - the application has active tenant access in that tenant, plus an assignment if required;
  - resource and scope grants are approved;
  - the assurance level and freshness satisfy the request (`max_age`, policy).
  Otherwise Central IAM re-authenticates upstream, with step-up if needed.
- **`prompt=none`** returns `login_required`, `interaction_required` or `access_denied` to the redirect URI instead of showing UI. **`prompt=login`** always re-authenticates upstream.
- An application session never outlives its SSO session. Revoking an SSO session revokes all its application sessions and refresh families.
- One browser holds at most one SSO session per tenant. Signing in to another tenant creates a separate SSO session. The browser holds a single `__Host-iam_sso` cookie, so it points at its latest session; an earlier session in another tenant is left to expire. Signing in as a different user in the same tenant revokes the browser's previous session (`replaced_by_another_sign_in`).
- **Routing and reuse order (ADR-021).** An explicit `tenant_hint` or verified `login_hint` domain routes first; otherwise the SSO cookie's tenant does. The session is looked up by cookie digest inside the routed tenant's transaction, so a session from another tenant is never found. Reuse slides the idle expiry (never past the absolute expiry) and records an `SSO_REUSE` auth event; it does not rotate the cookie.
- **What reuse re-checks:** session active and unexpired; the same identity provider is still the tenant's ACTIVE one; principal and membership ACTIVE and unexpired; guest policy (a session without its external identity is refused); assignment if required; the §3.2 tenant, access and resource/scope grant checks (the same `tenant_route` decision a fresh sign-in uses); assurance level; `max_age`. `SSO_REUSE` auth events are `DENIED` only when the user lost access; stale or low-assurance sessions are `FAILURE` and re-authenticate. The JIT app role (ADR-020) is re-checked on every **upstream** authentication, so a reused session relies on the last one, bounded by the session lifetime.
- **`prompt=none` mapping:** no usable session, expired or stale → `login_required`; assurance too low → `interaction_required`; the user lost access → `access_denied`. It never shows the organization page.

Composite foreign keys keep SSO sessions, application sessions, memberships and tenant access in the same tenant and principal.

### 8.2 Refresh-token rotation

```mermaid
sequenceDiagram
  participant Client
  participant IAM
  participant DB as PostgreSQL
  Client->>IAM: Present opaque refresh token
  IAM->>DB: Find token by keyed digest; lock token/family
  IAM->>DB: Authenticate client; check family, application session, SSO session, tenant, principal, membership, assignment, app access, resource/scope grants and expiry
  alt Token valid and unused
    IAM->>DB: Mark current token consumed
    IAM->>DB: Insert child token in same family
    IAM->>DB: Commit rotation atomically
    IAM-->>Client: New access token + new refresh token
  else Token already consumed / replay detected
    IAM->>DB: Record reuse and revoke family/session per policy
    IAM-->>Client: Reject refresh
  else Invalid, expired or revoked
    IAM-->>Client: Reject refresh
  end
```

Requirements:
- Generate high-entropy opaque refresh tokens.
- Store only keyed HMAC digests; keep the HMAC secret in Vault/KMS and version it for rotation.
- Rotate on every successful use.
- Use a transaction and row-level locking or equivalent concurrency control.
- Enforce one-time use and parent-child lineage within the same family.
- Detect reuse of consumed tokens.
- On replay, revoke the family and its application session and emit a high-priority security event. The SSO session and other applications are not revoked unless tenant policy says so.
- Apply idle and absolute expiry. The family absolute expiry never exceeds the SSO session's absolute expiry.
- The refresh request may name one `resource` from the family's original resource set (RFC 8707 down-scoping) and a subset of the original scopes. It can never add new resources or scopes.
- Authenticate confidential clients on every refresh.
- Never log raw refresh tokens.

Concurrent refresh requests must have deterministic behaviour. Lock the current token row; exactly one rotation succeeds, and a second use of the consumed token is treated as replay. No reuse grace period is allowed in the MVP. BFFs must serialize their own refresh calls.

### 8.3 Logout and revocation (ADR-017)

**RP-Initiated Logout 1.0** at `/iam/logout`:
1. Accept `id_token_hint` (signature validated; expiry ignored) and/or `client_id`, `post_logout_redirect_uri` and `state`.
2. Without a valid `id_token_hint`, show a CSRF-protected confirmation page.
3. Revoke the SSO session, all its application sessions and refresh families, and clear the SSO cookie.
4. Enqueue a **Back-Channel Logout 1.0** notification for every application under that SSO session that registered a `backchannel_logout_uri`.
5. Optionally redirect to Entra sign-out if tenant policy `upstream_logout=true`. Never claim global IdP logout is guaranteed.
6. Redirect to `post_logout_redirect_uri` only if it exactly matches a registered `POST_LOGOUT` URI for that client. Otherwise show the Central IAM signed-out page.
7. Record the event.

Back-channel logout token: `typ: logout+jwt`, RS256, with `iss`, `aud` (client ID), `iat`, `exp` (2 minutes), `jti`, `sub`, `sid`, and `events: {"http://schemas.openid.net/event/backchannel-logout": {}}`. It never contains `nonce`. Delivery runs through the `logout_notifications` outbox with exponential retry, egress allowlist, HTTPS only and a 5-second timeout. Failures go to dead letter and raise an alert. The receiving BFF must end its local session for the given `sid`/`sub`.

Front-channel logout is not supported.

**Administrative revocation.** Revoking a membership, tenant application access, application user assignment or tenant, or suspending a tenant, runs one transactional workflow: block new authorization and refresh, revoke the affected SSO sessions, application sessions and families, enqueue back-channel notifications, and audit.

**Residual window.** Locally validated access tokens remain valid until expiry, at most 5 minutes by default and 15 minutes at the platform maximum. High-risk APIs use introspection (§14.1) to see revocation immediately.

---

## 9. Identity and tenant data model

The canonical physical database contract is the DDL in `iam_api/migrations/` (DDD v3.0 §11). The following is the logical relationship model.

```mermaid
erDiagram
  TENANTS ||--o{ TENANT_DOMAINS : owns
  TENANTS ||--o{ TENANT_POLICIES : configures
  TENANTS ||--o{ IDENTITY_PROVIDERS : trusts
  IDENTITY_PROVIDERS ||--o{ EXTERNAL_IDENTITIES : issues
  PRINCIPALS ||--o{ EXTERNAL_IDENTITIES : maps
  TENANTS ||--o{ TENANT_MEMBERSHIPS : contains
  PRINCIPALS ||--o{ TENANT_MEMBERSHIPS : joins

  APPLICATIONS ||--o{ APPLICATION_REDIRECT_URIS : registers
  APPLICATIONS ||--o{ APPLICATION_CREDENTIALS : authenticates_with
  APPLICATIONS ||--o{ APPLICATION_TENANT_ACCESS : enabled_for
  TENANTS ||--o{ APPLICATION_TENANT_ACCESS : authorizes
  APPLICATION_TENANT_ACCESS ||--o{ APPLICATION_USER_ASSIGNMENTS : restricts
  TENANT_MEMBERSHIPS ||--o{ APPLICATION_USER_ASSIGNMENTS : assigned

  API_RESOURCES ||--o{ OAUTH_SCOPES : exposes
  APPLICATION_TENANT_ACCESS ||--o{ APPLICATION_RESOURCE_GRANTS : permits
  API_RESOURCES ||--o{ APPLICATION_RESOURCE_GRANTS : targets
  APPLICATION_RESOURCE_GRANTS ||--o{ APPLICATION_SCOPE_GRANTS : contains
  OAUTH_SCOPES ||--o{ APPLICATION_SCOPE_GRANTS : grants

  TENANT_MEMBERSHIPS ||--o{ SSO_SESSIONS : authenticates
  SSO_SESSIONS ||--o{ APPLICATION_SESSIONS : parents
  APPLICATION_TENANT_ACCESS ||--o{ APPLICATION_SESSIONS : enables
  APPLICATION_SESSIONS ||--o{ AUTHORIZATION_CODES : issues
  APPLICATION_SESSIONS ||--o{ REFRESH_TOKEN_FAMILIES : owns
  REFRESH_TOKEN_FAMILIES ||--o{ REFRESH_TOKENS : rotates
  SSO_SESSIONS ||--o{ LOGOUT_NOTIFICATIONS : notifies

  PRINCIPALS ||--o{ PLATFORM_ADMIN_ASSIGNMENTS : holds
  TENANTS ||--o{ ADMIN_APPROVALS : optional_approval
  TENANTS ||--o{ AUTH_EVENTS : records
  TENANTS ||--o{ AUDIT_EVENTS : records
  AUDIT_EVENTS ||--o{ AUDIT_EXPORT_OUTBOX : exports
```

### 9.1 Canonical MVP table inventory

| Domain | Tables | Notes |
|---|---|---|
| Tenant registry | `tenants`, `tenant_domains`, `tenant_policies` | Tenant lifecycle, verified domains, versioned policy |
| Global identity | `principals` | Stable global internal identity |
| Federation | `identity_providers`, `external_identities` | Tenant Entra configuration and external identity mapping |
| Membership | `tenant_memberships` | Tenant-specific user/service membership |
| Global client | `applications`, `application_redirect_uris`, `application_credentials` | One global client registration, URI allowlists and credentials |
| Tenant app access | `application_tenant_access`, `application_user_assignments` | Per-tenant enablement, approval, expiry, revocation and optional user assignment |
| API catalog (global) | `api_resources`, `oauth_scopes` | Platform-registered audiences and scopes |
| API authorization (tenant) | `application_resource_grants`, `application_scope_grants` | Tenant approval of resources and scopes for an application |
| Session/token | `sso_sessions`, `application_sessions`, `authorization_codes`, `refresh_token_families`, `refresh_tokens` | SSO, per-client sessions and token lifecycle |
| Logout delivery | `logout_notifications` | Durable back-channel logout delivery |
| Signing | `signing_keys`, `key_rotation_events` | Key metadata and lifecycle; no private key bytes |
| Platform admin | `platform_admin_assignments` | Global platform administration assignment |
| Optional governance | `admin_approvals` | Include only if approval workflow is enabled |
| Security/audit | `auth_events`, `audit_events`, `audit_export_outbox` | Authentication history, admin audit and reliable export |

The schema includes monthly partitions for `auth_events` and `audit_events`; production partition automation must create future partitions ahead of time.

### 9.2 Deferred tables and features

Do not add these to the MVP migration set:

- `roles`
- `role_scopes`
- `membership_roles`
- `platform_permissions`
- `platform_role_permissions`
- `platform_admin_auth_methods`
- `platform_admin_webauthn_credentials`
- `platform_admin_recovery_events`

Local break-glass authentication and its persistence model require a separate security design if introduced later. Do not create a shared default local administrator password.

### 9.3 Global versus tenant-scoped entities

Global:
- `principals`
- `applications`, `application_redirect_uris`, `application_credentials`
- `api_resources`, `oauth_scopes`
- `signing_keys`, `key_rotation_events`
- `platform_admin_assignments` (platform-wide; holders must be members of the platform tenant)

Tenant-scoped (RLS forced):
- `tenant_domains`, `tenant_policies`
- `identity_providers`, `external_identities`, `tenant_memberships`
- `application_tenant_access`, `application_user_assignments`
- `application_resource_grants`, `application_scope_grants`
- `sso_sessions`, `application_sessions`, `authorization_codes`, `refresh_token_families`, `refresh_tokens`
- `logout_notifications`

`tenants` is a platform registry, not an ordinary tenant-owned table. Access must be restricted to the platform control plane.

---

## 10. CRUD attribution and audit architecture

Every administrative mutation must be attributable. Record metadata on the current row and retain historical changes in append-only audit events.

### 10.1 Current-row metadata

Mutable configuration tables use:
- `created_at`
- `created_by`
- `updated_at`
- `updated_by`
- `version`

The actor IDs reference the stable internal principal ID where a human/service principal exists. `created_by` is immutable after insertion. `updated_by` is derived by the backend from verified authentication context, never trusted from the request body.

`version` supports optimistic concurrency. Reads return `ETag: "<version>"`; updates must send `If-Match` with it. A missing header returns `428 Precondition Required` and a stale version `412 Precondition Failed` (RFC 9110).

Some lifecycle/security records use explicit fields such as `granted_by`, `approved_by`, `revoked_at` and `revocation_reason` in addition to standard actor metadata.

### 10.2 Append-only audit event

An audit event captures:
- `actor_principal_id` where available.
- `actor_type` (`USER`, `PLATFORM_ADMIN`, `TENANT_ADMIN`, `SERVICE`, `SYSTEM`, `MIGRATION`).
- `actor_reference` for a controlled service/job reference when no principal exists.
- `tenant_id`, nullable for global platform actions.
- `action`, `resource_type`, `resource_id`.
- `outcome` (`SUCCESS`, `FAILURE`, `DENIED`).
- `occurred_at`, `request_id`, `correlation_id`.
- `source_ip` and `user_agent` where appropriate.
- Redacted `before_state` and `after_state`.
- Additional safe metadata.

Do not store passwords, client secrets, private keys, raw access/refresh tokens, authorization codes, cookies, PKCE verifiers or unnecessary personal data.

### 10.3 Transactional write path

```mermaid
sequenceDiagram
  actor Admin
  participant API as FastAPI Admin API
  participant AUTH as AuthN/AuthZ Context
  participant DB as PostgreSQL
  participant OUTBOX as Audit Export Worker
  participant SIEM

  Admin->>API: CRUD request
  API->>AUTH: Verify actor and tenant context
  AUTH-->>API: Trusted principal + actor type + tenant
  API->>API: Validate operation and authorization
  API->>DB: Begin transaction
  API->>DB: Update row with actor and expected version
  API->>DB: Insert audit_events record
  API->>DB: Insert audit_export_outbox record
  API->>DB: Commit
  DB-->>API: Commit result
  API-->>Admin: Success / conflict / denial
  OUTBOX->>DB: Read pending outbox records
  OUTBOX->>SIEM: Deliver event
  SIEM-->>OUTBOX: Acknowledge
  OUTBOX->>DB: Mark delivered
```

The business mutation, audit event and export-outbox record commit atomically. The audit and outbox inserts are made by calling the `SECURITY DEFINER` function `central_iam.record_audit_event(...)` inside the same transaction (ADR-027). The function is owned by the `NOLOGIN` role `central_iam_audit_writer` and reads the actor and tenant from transaction-local context, never from parameters. The runtime role has `EXECUTE` on the function and no direct write privilege on event or outbox tables. If the audit write fails, the mutation rolls back. SIEM availability is never required in the synchronous transaction, because the outbox provides durable asynchronous delivery. Authentication events use `central_iam.record_auth_event(...)` in the same way.

### 10.4 Audit immutability and access

- Runtime application roles must not update or delete audit/authentication event rows.
- Audit readers are separate least-privilege identities.
- Partition management and retention are restricted operational activities.
- Export failures are retried and eventually moved to a controlled dead-letter state.
- Alert on missing partitions, growing outbox backlog and repeated delivery failure.
- Retention and legal hold must follow customer contracts and applicable law.

---

## 11. PostgreSQL tenant isolation and database access

### 11.1 Layered isolation

Tenant isolation is enforced through multiple layers:

1. Trusted tenant resolution at the protocol/API boundary.
2. Tenant context bound to sessions and tokens.
3. Tenant-scoped repository methods and queries.
4. Composite foreign keys and tenant-aware uniqueness.
5. PostgreSQL Row-Level Security on tenant-owned tables.
6. API-level object authorization.
7. Negative cross-tenant security tests.

### 11.2 RLS operating pattern

For tenant-owned operations, the application:
1. Authenticates and authorizes the request.
2. Begins a database transaction.
3. Sets `app.tenant_id` transaction-locally from trusted server-side context.
4. Sets `app.actor_principal_id` transaction-locally for mutation attribution.
5. Executes tenant-scoped operations.
6. Commits or rolls back.

Never set these values from untrusted request fields. Do not allow connection-pool reuse to leak tenant context between transactions.

**RLS limitation:** a custom PostgreSQL GUC is not a cryptographically protected tenant identity. A compromised application role with arbitrary SQL execution may be able to change a custom GUC. RLS is defense in depth, not the sole security boundary. Use parameterized SQL, restricted runtime roles, strict API authorization and no arbitrary SQL execution.

### 11.3 Database roles

Recommended role separation:

| Role | Responsibility |
|---|---|
| Schema owner | Non-login owner of schema/tables/functions |
| Migrator | Controlled DDL role used only by deployment pipeline |
| Runtime | Least-privilege application DML; `EXECUTE` on audit and lookup functions; no ownership, superuser, `BYPASSRLS` or direct event writes |
| Audit writer | `NOLOGIN` owner of the `SECURITY DEFINER` event functions; append-only insert into event and outbox tables |
| Audit reader | Read-only audit access for approved services |
| Export worker | Read pending outbox and update delivery state only |
| Partition manager | Create partitions and perform approved retention operations |

Do not grant runtime `TRUNCATE`, unrestricted schema creation, audit update/delete, table ownership, superuser or `BYPASSRLS`.

---

## 12. Application integration patterns

### 12.1 Web application — recommended BFF

- Browser redirects to Central IAM.
- BFF handles the authorization-code exchange.
- Tokens remain server-side.
- Browser receives a Secure, HttpOnly, SameSite cookie.
- BFF applies CSRF protection to state-changing requests.
- BFF calls APIs using audience-specific access tokens.

Avoid storing long-lived bearer or refresh tokens in browser local storage.

### 12.2 Client types and authentication (ADR-025)

| Type | Client | Grants | Client authentication |
|---|---|---|---|
| `WEB` (server-side app / BFF) | Confidential | `authorization_code`, `refresh_token` | `private_key_jwt` (preferred), `tls_client_auth`, or `client_secret_basic` |
| `NATIVE` (desktop/mobile) | Public | `authorization_code`, `refresh_token` | `none` + PKCE S256; RFC 8252 redirect URIs; system browser only (no embedded web views) |
| `SERVICE` | Confidential | `client_credentials` | `private_key_jwt` or `tls_client_auth` only |

- **Browser SPAs are not supported as public clients in the MVP.** They must use a BFF, which keeps tokens off the browser. This removes the need for CORS on the token endpoint.
- **`private_key_jwt` (RFC 7523).** Client public keys are registered as a static JWKS (no `jwks_uri` fetching in the MVP). The assertion `aud` must be exactly the Central IAM issuer identifier, a single string. `exp` is at most 5 minutes after `iat`. `jti` is cached in Redis until expiry, and a replayed assertion is rejected (fail closed if Redis is unavailable).
- **`tls_client_auth` (RFC 8705).** The certificate's SHA-256 thumbprint is registered. TLS terminates at an ingress configured to forward the verified client certificate over a trusted internal hop only.
- **`client_secret_basic`.** A 256-bit secret generated by Central IAM and shown once, stored as a keyed HMAC digest. At most two active secrets, each expiring in no more than 12 months.
- Credential changes are privileged and audited, and support overlap for rotation (`application_credentials`).

### 12.3 Service-to-service (ADR-026)

- A `SERVICE` application is bound to **exactly one tenant** (`service_tenant_id`) and **one dedicated service principal** (`principal_type = SERVICE`), which holds an active `SERVICE` membership in that tenant. The tenant comes from the registration, never from the request.
- Token request: `grant_type=client_credentials`, client authentication, a required `resource`, and optional `scope`. Issued scopes = requested ∩ approved scope grants for (service tenant, application, resource). If `scope` is omitted, no scopes are issued.
- Token: `sub` = service principal, `tenant_id` = bound tenant, `aud` = resource, default lifetime 5 minutes.
- No ID token, refresh token, SSO session or application session is created.
- Cross-tenant platform services are out of the MVP.
- The API applies resource and object authorization. Credentials are rotated and every change is audited.

---

## 13. Platform and tenant administration

Platform administration is a separate control plane from tenant user authorization.

### 13.1 Platform administration responsibilities

Platform administrators manage:
- Tenant onboarding, suspension and retirement.
- Global application registrations and redirect URI allowlists.
- Tenant application-access grants.
- Platform IdP configuration.
- Signing-key lifecycle and global security configuration.
- Platform administrator assignments.
- Cross-tenant operational controls and audit access.

Tenant-delegated administration is deferred from MVP. Until a separately approved tenant-administration model is implemented, tenant configuration and access administration are performed by authorized platform administrators. Future tenant administrators must be constrained to their own tenant and must not change global application registrations, signing keys or other tenants' configuration.

### 13.2 Platform admin authentication (ADR-029)

- **Platform tenant.** A reserved tenant (`tenant_key = platform`, `is_platform_tenant = true`) federates to the platform operator's own dedicated Entra directory, through the same OIDC flow as any tenant.
- **Admin identities.** Platform administrators use separate admin identities, not ordinary end-user accounts. Each holds an active membership in the platform tenant **and** an active `platform_admin_assignments` row.
- **Admin console.** A registered `WEB` (BFF) client in the platform tenant.
- **Admin API resource.** The admin API is a registered resource with audience `https://<iam-host>/iam/api` and scopes `admin.read`, `admin.write` and `audit.read`. Admin API requests carry Central IAM access tokens for that audience.
- **Online check.** Every admin request validates the token, then re-checks the assignment and role in the database. A revoked assignment takes effect on the next request.
- **Session check.** The token's `sid` must name an ACTIVE, unexpired SSO session (idle and absolute) of the same principal and platform membership. Signing out, revoking the session or its expiry ends admin access on the next request, not at token expiry. A token without a live session gets `401 invalid_token`, so the console signs in again; inactive principals, memberships and roles are still `403` and are checked first.
- **Assurance.** All admin access requires assurance ≥ `MFA`; the platform directory should require phishing-resistant MFA through Conditional Access. High-impact operations require `auth_time` within 15 minutes; otherwise the API returns a step-up error and the console re-authenticates with `max_age=900`. High-impact operations are key compromise response, IdP trust changes, platform-admin assignment changes, tenant suspension/retirement, tenant-wide revocation, disabling or retiring an application (which ends its sessions in every tenant), and suspending or revoking an application's tenant access (which ends its sessions in that tenant).
- **Bootstrap.** A one-time Kubernetes Job (`python -m app.ops.bootstrap`) creates, in one transaction, the platform tenant, its tenant policy, its Entra IdP record, and for each initial administrator a principal, external identity (platform `tid` + `oid`), membership and role assignments.
  - It runs as `central_iam_migrator`, the only role allowed to record `SYSTEM` audit actors. Every created object is audited with `actor_reference = bootstrap:<release>`.
  - It refuses to run if a platform tenant or any active platform-admin assignment exists.
  - **Outside local it requires at least two different administrators, with `PLATFORM_ADMIN` and `SECURITY_ADMIN` held by different people.** An assignment needs an approver other than its proposer and its recipient, so with a single bootstrapped admin no second admin could ever be approved. Locally, one admin is allowed.
- Every privileged action is audited.

### 13.3 Platform roles

The fixed platform role set is enforced centrally in FastAPI and represented through `platform_admin_assignments`. There is no general permission catalog in the MVP.

| Capability | `PLATFORM_ADMIN` | `SECURITY_ADMIN` | `AUDITOR` |
|---|---|---|---|
| Tenants, domains, policies, memberships, assignments | Write | Read | Read |
| Applications, redirect URIs, credentials, tenant access, grants, API catalog | Write | Read | Read |
| IdP trust configuration | Read | Write | Read |
| Signing keys, key compromise, tenant-wide/session revocation | — | Write | Read |
| Platform-admin assignments | Propose | Approve | Read |
| Audit search | Read | Read | Read |

- No principal can grant or approve a role for themselves.
- Platform-admin assignment changes need a `PLATFORM_ADMIN` proposer and a different `SECURITY_ADMIN` approver.

Avoid introducing `SUPER_ADMIN` as a universal bypass role. If a highest-privilege operational role is required, define its exact permissions, dual-control requirements and break-glass procedures explicitly.

Only introduce `TENANT_ADMIN` / `APP_ADMIN` in tenant-scoped administration when the tenant delegation workflow is implemented. Do not treat these labels as an implemented granular RBAC system.

High-impact actions such as key compromise response, global IdP changes, platform admin assignment and tenant-wide revocation should have strong assurance, explicit audit and approval controls appropriate to the deployment's risk profile.

### 13.4 Break-glass

A local emergency administrator path is not part of the default MVP. If business continuity requires it, design it separately with:
- No shared default password.
- Strong phishing-resistant authentication such as WebAuthn/FIDO2.
- Offline recovery material and dual custody where feasible.
- Alerting on every use.
- Time-bounded access and immediate post-use review.
- Independent audit and recovery tests.

---

## 14. API surface and protocol endpoints

Illustrative endpoint groups (final paths and payloads are defined in API contracts):

| Endpoint group | Purpose |
|---|---|
| `/iam/.well-known/openid-configuration` | OIDC discovery metadata |
| `/.well-known/oauth-authorization-server/iam` | RFC 8414 metadata (path-insertion form; same content) |
| `/iam/authorize` | Authorization Code flow (+ SSO reuse, home-realm discovery) |
| `/iam/callback/entra` | Upstream Entra redirect URI (Central IAM's own callback) |
| `/iam/token` | Authorization-code, refresh-token and client-credentials grants |
| `/iam/jwks` | Public signing keys |
| `/iam/userinfo` | OIDC UserInfo (`sub` + claims of granted OIDC scopes) |
| `/iam/logout` | RP-Initiated Logout |
| `/iam/revoke` | RFC 7009 revocation (refresh tokens) |
| `/iam/introspect` | RFC 7662 introspection for registered resource-server clients only |
| `/iam/api/v1/admin/tenants` | Tenant lifecycle, domains, policies |
| `/iam/api/v1/admin/tenants/{tenant_id}/identity-providers` | Tenant federation configuration |
| `/iam/api/v1/admin/tenants/{tenant_id}/memberships` | Membership pre-provisioning (single/bulk by Entra `oid`), suspend, revoke |
| `/iam/api/v1/admin/applications` | Global application registration, redirect URIs, credentials |
| `/iam/api/v1/admin/api-resources` | Global API resource and scope catalog |
| `/iam/api/v1/admin/tenants/{tenant_id}/applications` | Tenant application access and user assignments |
| `/iam/api/v1/admin/tenants/{tenant_id}/grants` | Tenant application resource/scope grants |
| `/iam/api/v1/admin/tenants/{tenant_id}/sessions` | Session search and revocation |
| `/iam/api/v1/admin/signing-keys` | Signing-key lifecycle |
| `/iam/api/v1/admin/platform-admins` | Platform admin assignments |
| `/iam/api/v1/admin/audit-events` | Authorized audit search |
| `/iam/health/live` | Process liveness |
| `/iam/health/ready` | Dependency/readiness status |

Public protocol endpoints and administrative endpoints have separate authorization and rate-limit policies. Health endpoints never expose secrets, tenant data or detailed dependency errors.

### 14.1 Protocol conventions (ADR-031, ADR-032)

- **Issuer** `https://<iam-host>/iam`, exactly, with no trailing slash.
- **Authorization responses** include `iss` (RFC 9207), and metadata sets `authorization_response_iss_parameter_supported: true`.
- **Metadata** advertises only what is implemented:
  - `response_types_supported: ["code"]`, `response_modes_supported: ["query"]`
  - `grant_types_supported`: `authorization_code`, `refresh_token`, `client_credentials`
  - `code_challenge_methods_supported: ["S256"]`
  - `id_token_signing_alg_values_supported: ["RS256"]`, `subject_types_supported: ["public"]`
  - `token_endpoint_auth_methods_supported`: `private_key_jwt`, `tls_client_auth`, `client_secret_basic`, `none`
  - `backchannel_logout_supported: true`, `backchannel_logout_session_supported: true`
  - `request_parameter_supported: false`, `claims_parameter_supported: false`
  - `scopes_supported`: OIDC scopes only
  - endpoint URLs for end session, revocation, introspection and UserInfo
- **Revocation.** `/iam/revoke` accepts refresh tokens and revokes the family. Access tokens return `unsupported_token_type`, because they are not stored and are short-lived.
- **Introspection.** `/iam/introspect` is callable only by the confidential client registered as `introspection_client_id` of an API resource. It returns `active=true` only if the token is valid, `aud` equals that resource, and the SSO session, membership, tenant access and assignment are still active. Use it only for high-risk operations, never on every request. It is rate-limited.
- **Token-endpoint errors** follow RFC 6749 §5.2. `Cache-Control: no-store` applies to all token, introspection and UserInfo responses.

---

## 15. Deployment architecture on Kubernetes

```mermaid
flowchart TB
  INTERNET["Users / Applications"]
  WAF["WAF / Load Balancer"]
  ING["Ingress / TLS termination"]

  subgraph K8S["Self-hosted Kubernetes"]
    API["Central IAM API replicas<br/>FastAPI"]
    WORKER["Background workers<br/>audit export / cleanup / partition checks"]
    CRON["Controlled scheduled jobs"]
    NET["Network Policies"]
  end

  PG[("PostgreSQL HA<br/>Primary + replicas / backups")]
  REDIS[("Redis HA<br/>cache / rate limit / transient state")]
  VAULT["Vault / KMS / HSM"]
  SIEM["SIEM / immutable archive"]
  MON["Prometheus / Grafana / logs / traces"]

  INTERNET --> WAF --> ING --> API
  API --> PG
  API --> REDIS
  API --> VAULT
  API --> MON
  WORKER --> PG
  WORKER --> SIEM
  WORKER --> MON
  CRON --> PG
  CRON --> MON
  NET -. "restrict east-west traffic" .- API
```

### 15.1 Production deployment controls

- Run API replicas across nodes/zones where supported.
- Use readiness/liveness probes with unauthenticated health endpoints that expose minimal data.
- Run as non-root with read-only filesystem where feasible.
- Use Kubernetes service accounts and workload identity for Vault/KMS access.
- Store no private signing keys or plaintext client secrets in images or source.
- Use Kubernetes Secrets only as a controlled delivery mechanism where unavoidable; prefer external secret integration and short-lived workload identity.
- Enforce NetworkPolicies and least-privilege Kubernetes RBAC.
- Use resource requests/limits, disruption budgets and topology spread.
- Use TLS for external and internal sensitive traffic.
- Use PostgreSQL HA, tested backup/restore and point-in-time recovery.
- Redis must not be the only durable store for sessions, refresh tokens or audit events.
- Use signed images, SBOM, vulnerability scanning and admission controls.
- Keep configuration/secrets separate by environment.

### 15.2 PostgreSQL and Redis responsibilities

PostgreSQL:
- Tenants, policies and IdP configuration.
- Principals, external identities and memberships.
- Global applications and tenant access grants.
- API resources and scope grants.
- Sessions, authorization codes and refresh-token lifecycle.
- Signing-key metadata.
- Platform admin assignments.
- Authentication/audit events and audit outbox.

Redis:
- Short-lived OIDC authorization transactions (state, nonce, upstream PKCE verifier, bound tenant), at most 10 minutes.
- `private_key_jwt` assertion `jti` replay cache.
- Rate limiting and abuse counters.
- JWKS/discovery cache where appropriate.
- Non-authoritative cache.
- Short-lived distributed coordination.

Redis loss must not silently erase durable refresh-token/session state or audit history.

---

## 16. Resilience, failure modes and recovery

| Failure | Expected behavior |
|---|---|
| Entra unavailable | New federated sign-ins fail safely; existing API JWT validation can continue until token expiry |
| PostgreSQL unavailable | Do not issue new sessions/tokens when durable state cannot be committed; return controlled error |
| Redis unavailable | Degrade or reject flows requiring transient state/rate limiting according to policy; do not bypass state validation |
| Vault/KMS unavailable | Do not sign using an unapproved fallback key; existing APIs can validate cached public keys |
| SIEM unavailable | Persist audit event and outbox locally; retry asynchronously; alert on backlog |
| Unknown JWT `kid` | Refresh trusted JWKS once; reject if still unknown |
| Membership revoked | Block new authorization/refresh; revoke sessions/families; existing JWTs expire or are checked online |
| Tenant app access revoked | Block new authorization/refresh; revoke associated sessions/families |
| Signing key compromised | Stop signing with compromised key, rotate, publish trusted replacement and invoke incident revocation process |
| Missing audit partition | Fail closed for operations requiring audit. Prevented by the 12-month runway, the daily maintenance job and alerts at 60/30 days (ADR-028) |
| Refresh-token replay | Reject; revoke the family and application session; emit high-priority security event |
| Back-channel logout endpoint unavailable | Retry with backoff, then dead letter and alert; Central IAM-side revocation is already committed |
| Redis unavailable during `private_key_jwt` | Reject client assertions (cannot check `jti` replay); fail closed |

### 16.1 Backup and disaster recovery

- Define RPO/RTO with business and security owners.
- Enable encrypted PostgreSQL backups and point-in-time recovery.
- Back up required configuration and public key metadata.
- Protect Vault/KMS recovery and key continuity independently.
- Test restoration into an isolated environment.
- Verify tenant data, membership, application grants, sessions/revocation state and audit continuity after restore.
- Treat recovery of private signing keys as a separately controlled process.
- Do not restore stale refresh-token state without considering replay/revocation implications.

---

## 17. Observability and security monitoring

Capture:
- Authentication success/failure/denial.
- Tenant resolution and tenant access denial.
- External identity link/unlink.
- Membership grant/suspend/revoke.
- Application registration and redirect URI changes.
- Tenant application grant/approval/revoke.
- Resource/scope grant changes.
- Session creation/logout/revocation.
- Refresh-token rotation and reuse detection.
- Admin assignment changes.
- Signing key lifecycle.
- Audit export delivery and backlog.

Use structured logs, metrics and distributed traces with request/correlation IDs. Never log raw tokens, authorization codes, cookies, secrets, PKCE verifiers or private key material.

Useful metrics include:
- Login success/failure rate by provider/tenant.
- OIDC callback and token exchange latency.
- Authorization denial counts by reason.
- Refresh success/replay rates.
- Active sessions and token family counts.
- JWKS cache refreshes and unknown `kid` counts.
- PostgreSQL pool saturation and query latency.
- Redis latency/availability.
- Audit outbox pending count and oldest event age.
- Key rotation status and expiry horizon.

Tenant identifiers and user identifiers in telemetry should follow privacy and cardinality policies. Avoid using raw personal identifiers as metric labels.

---

## 18. Security baseline and release gates

### 18.1 Protocol security

- Authorization Code + PKCE S256.
- Exact redirect URI validation.
- State and nonce validation.
- No implicit flow.
- No Resource Owner Password Credentials grant.
- Client authentication appropriate to application type.
- Strict issuer/audience/signature/time validation.
- No arbitrary issuer discovery or JWKS URLs.
- Secure cookies, CSRF protection and strict CORS.
- No long-lived bearer tokens in browser local storage.
- Rate limits and abuse protection on public endpoints.

### 18.2 Tenant security

- Deny by default.
- Tenant context is derived from trusted server-side state.
- Every tenant-owned query includes tenant context.
- Composite foreign keys enforce tenant/principal/application consistency.
- RLS is enabled and forced on the intended tenant-owned tables.
- Runtime DB role is not owner, superuser or `BYPASSRLS`.
- API enforces object-level tenant authorization.
- Cache keys and background jobs carry tenant context.
- Cross-tenant negative tests cover all tenant-owned resources.

### 18.3 Audit and administrator security

- Actor identity comes from verified server-side context.
- Mutable configuration includes actor/timestamp/version metadata.
- Audit event is committed atomically with high-impact mutation.
- Runtime cannot update/delete audit rows.
- Audit outbox delivery is monitored.
- Admin operations use strong assurance and least privilege.
- Platform and tenant administrative boundaries are distinct.
- Secrets and credentials are redacted.

### 18.4 Release-blocking conditions

Do not release if any of these are true:
- Invalid signature, issuer, audience, token type or expired token is accepted.
- Cross-tenant access is possible.
- Tenant can be changed by tampering with browser input.
- PKCE/state/nonce validation can be bypassed.
- Refresh-token replay protection is absent or fails.
- A high-impact administrative mutation can commit without required audit.
- Private keys, raw bearer tokens or secrets are exposed.
- Runtime DB role bypasses RLS or can mutate audit history.
- Key rotation and compromise response are untested.
- Backup restore has not been demonstrated.
- Critical security findings remain unresolved.
- Required load, concurrency and failure tests have not passed.

---

## 19. Performance and capacity principles

Do not set production capacity based on assumed user counts alone. Measure:
- Authorization requests per second.
- Callback/token exchange throughput.
- Concurrent sessions.
- Refresh-token rotation rate.
- API JWT validation throughput.
- PostgreSQL transaction/query latency.
- Redis operation rate.
- JWKS cache hit ratio.
- Audit event write and export throughput.

Design principles:
- Keep APIs stateless where possible.
- Scale FastAPI replicas horizontally.
- Use connection pooling and budget total connections across all pods/workers.
- Keep authentication and token transactions short.
- Avoid synchronous SIEM calls in the authentication request path.
- Use bounded cache TTLs and explicit invalidation for tenant/app/policy changes.
- Use database indexes based on query plans and load tests.
- Test burst traffic, provider slowness, database failover, refresh-token contention and audit backlog growth.

---

## 20. Implementation roadmap

The single delivery roadmap is the Blueprint sprint plan (`docs/04-Central-IAM-Production-Architecture-Development-Blueprint-v1.2.md` §20), per ADR-034. The verification gates in the ADR register §3 apply.

### Later capabilities
- Tenant RBAC and delegated tenant administration.
- Granular platform permission catalog.
- Advanced dual-control/PAM workflows.
- Optional local WebAuthn/FIDO2 break-glass persistence.
- Additional identity-provider adapters.
- SCIM provisioning/deprovisioning.
- Cross-tenant principal linking; shared Entra directories across tenants.
- DPoP / sender-constrained tokens, PAR, JAR (ADR-033).
- Public browser SPA clients; `offline_access`; user consent screens.
- Advanced consent and federation lifecycle capabilities.

---

## 21. Architecture decision records

The canonical ADR register, covering ADR-001 to ADR-034 with rationale and standards basis, is `docs/05-Central-IAM-ADR-Design-Gap-Resolutions-v1.0.md`. This document applies those decisions. Do not maintain a separate register here.

---

## 22. Production acceptance checklist

### Architecture and identity
- [ ] Global application registration is implemented once per application.
- [ ] Each tenant has an explicit application-access grant.
- [ ] Tenant resolution is bound to the server-side OIDC transaction.
- [ ] Entra issuer, tenant ID, audience and immutable subject are validated.
- [ ] Email is not used as the identity key.
- [ ] MFA/assurance evidence is validated and unknown evidence is not treated as satisfied.

### Authorization
- [ ] Active tenant, application, tenant app access and membership are checked.
- [ ] API resource and scope grants are checked for each requested audience.
- [ ] Full tenant RBAC is not required for MVP.
- [ ] APIs enforce tenant and object-level authorization.

### Tokens and sessions
- [ ] SSO reuse, `prompt=none`, `prompt=login` and `max_age` behave per §8.1.
- [ ] RP-initiated logout and back-channel logout delivery pass; no open redirect on logout.
- [ ] Access tokens use `typ: at+jwt`, RS256 and a single `aud`; resource indicators enforced.
- [ ] `private_key_jwt` audience rule and `jti` replay protection pass.
- [ ] PKCE S256, state and nonce validation pass.
- [ ] Authorization codes are single-use and bound to client/redirect/session.
- [ ] Access tokens are short-lived, audience-bound and signed asymmetrically.
- [ ] APIs reject ID tokens and invalid JWT profiles.
- [ ] Refresh tokens are digested, rotated and replay-protected.
- [ ] Logout, membership revocation and app-access revocation behavior is documented.

### Database and audit
- [ ] Canonical schema matches Database Design v3.0 (DDL 000–010), and `verify_ddl.sh --fresh` passes.
- [ ] Event-partition runway ≥ 12 months with maintenance job and alerts running.
- [ ] DDL runs against the exact selected PostgreSQL version.
- [ ] Composite FK and tenant consistency tests pass.
- [ ] RLS tests pass under the actual runtime role.
- [ ] Runtime role has no owner/superuser/`BYPASSRLS` privileges.
- [ ] CRUD actor attribution is derived from trusted context.
- [ ] Audit and outbox records commit atomically with protected mutations.
- [ ] Audit immutability and export retry behavior are tested.
- [ ] Partition automation and retention controls are operational.

### Platform operations
- [ ] Key rotation and compromise response are tested.
- [ ] Vault/KMS access uses workload identity and least privilege.
- [ ] PostgreSQL backup/restore and failover are tested.
- [ ] Redis outage behavior is tested.
- [ ] Monitoring, alerting and runbooks are ready.
- [ ] Load, soak, concurrency and penetration tests pass.
- [ ] No unresolved critical security findings remain.

---

## 23. Glossary

| Term | Meaning |
|---|---|
| Tenant | An organization/customer boundary inside Central IAM |
| Principal | Stable internal identity representing a human or service |
| External identity | Identity presented by a trusted upstream IdP |
| Membership | A principal's relationship and access lifecycle within a tenant |
| Application | Globally registered OAuth/OIDC client |
| Tenant application access | Explicit permission for a tenant to use a global application |
| API resource | Protected API/audience |
| Scope | Permission requested for an API |
| Authorization code | Short-lived, one-time code exchanged for tokens |
| Access token | Token presented to a resource API |
| Refresh token | Opaque credential used to obtain new access tokens |
| JWKS | Public keys used by APIs to validate JWT signatures |
| RLS | PostgreSQL Row-Level Security |
| BFF | Backend-for-Frontend; keeps browser tokens server-side |
| Assurance | Evidence about authentication strength and freshness |
| Audit outbox | Durable queue of audit events awaiting external delivery |

---

## 24. Final architecture summary

Central IAM is a shared multi-tenant federation and authorization service. Each application is registered once globally, while each tenant is separately granted access. Entra authenticates users and performs MFA; Central IAM validates the federation response, maps a stable global principal, checks tenant membership and application/API scope grants, persists the session and issues its own audience-bound tokens. APIs validate those tokens locally using cached JWKS and enforce tenant/object authorization. PostgreSQL stores durable identity, access, session, token and audit state; Redis is limited to cache and ephemeral coordination; Vault/KMS/HSM protects signing keys. Every administrative mutation is attributable and recorded in append-only audit history.

**This system design, the PostgreSQL Database Design v3.0 and the ADR register v1.0 must be treated as a single architecture contract.** Changes to tables, tenant boundaries, token claims, authorization decisions or audit behavior require coordinated updates to both documents, API contracts, migrations and security tests.
