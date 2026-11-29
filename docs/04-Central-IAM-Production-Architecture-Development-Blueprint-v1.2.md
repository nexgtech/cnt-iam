# Central Enterprise IAM
> **Key custody (ADR-039, 29 November 2026):** secrets, signing keys and certificates are held in **Azure Key Vault** (Premium, HSM-backed) with AKS Workload Identity. Where this document says "Vault" or "Vault transit", read Azure Key Vault and its key **sign** operation.

## Production Architecture & Development Blueprint v1.2

**Document type:** Architecture and implementation specification  
**Status:** Canonical implementation blueprint aligned with BRD v1.2, System Design v3.0, Database Design v3.0 and ADR register v1.0  
**Version:** 1.2  
**Date:** 28 November 2026  
**Technology:** Python, FastAPI, PostgreSQL 15, Redis, Microsoft Entra ID, HashiCorp Vault, Kubernetes

---

## Document control

This blueprint is the implementation and delivery guide and owns the single delivery roadmap (§20).
- System Design v3.0 is authoritative for system behaviour and trust boundaries.
- Database Design v3.0 is authoritative for the database contract.
- BRD v1.2 is authoritative for business scope and functional requirements.
- The ADR register (`docs/05-Central-IAM-ADR-Design-Gap-Resolutions-v1.0.md`) is the only decision register.

If a conflict is found, stop and update the affected documents together rather than silently choosing one.

## 1. Executive Summary

Central Enterprise IAM is a centralized identity and access management platform designed to provide secure authentication, authorization, identity federation, token issuance and tenant-aware access management for multiple enterprise applications.

The platform provides a single authentication and authorization layer for applications belonging to different customers or business tenants.

Each enterprise tenant has its own identity provider configuration, memberships, application access and API authorization grants while sharing centrally operated IAM infrastructure. In the MVP, platform administrators perform this configuration; tenant-delegated administration is deferred.

Central IAM will act as:

- An OAuth 2.0 Authorization Server.
- An OpenID Connect Provider for supported authentication flows.
- An identity federation layer integrating external identity providers.
- A centralized access-token issuer.
- A tenant-aware authorization service.
- A centralized session and refresh-token manager.
- A platform administration and auditing system.

## 1.1 Primary objectives

1. Provide centralized authentication for multiple enterprise applications.
2. Support multiple enterprise tenants in a shared deployment.
3. Integrate Microsoft Entra ID as the initial external identity provider.
4. Support global application registration with tenant-specific access configuration.
5. Maintain a stable internal identity independent of external identity providers.
6. Issue centrally managed JWT access tokens.
7. Enforce tenant, application, resource and scope authorization.
8. Support centralized session and token lifecycle management.
9. Provide auditable administrative operations.
10. Support secure deployment on self-hosted Kubernetes infrastructure.

## 1.2 Non-goals for MVP

The initial release will not include:

- A complete consumer identity platform.
- Social login providers.
- Local username/password authentication.
- Full enterprise role hierarchy and delegated administration.
- Fine-grained policy authoring language.
- Custom MFA implementation.
- Microservices architecture.
- An identity governance and access review engine.
- SCIM provisioning unless required by the first application integration.
- A general-purpose authorization policy engine.

These can be introduced through later architectural increments.

---

# 2. Architecture Principles

The following principles are mandatory.

| Principle | Implementation |
|---|---|
| Secure by default | Deny access unless all required authorization checks pass |
| Tenant isolation | Enforce tenant boundaries in application logic and PostgreSQL |
| Identity independence | Use internal principal identifiers |
| Standards-based | Implement OAuth 2.0 and OpenID Connect specifications |
| Least privilege | Separate platform administrators, tenant users and service identities |
| Centralized token issuance | APIs trust Central IAM-issued tokens |
| Key protection | Private signing keys remain in Vault/KMS/HSM |
| Auditable operations | Administrative changes produce immutable audit records |
| Resilient operation | PostgreSQL remains authoritative; Redis is non-authoritative |
| Extensibility | Modular monolith with future service extraction capability |
| Defense in depth | Combine application authorization, database controls and infrastructure security |

---

# 3. High-Level System Architecture

## 3.1 Logical architecture

```mermaid
flowchart TB
    USER[Enterprise Users]
    APP[Enterprise Applications]
    API[Protected APIs]

    subgraph IAM[Central Enterprise IAM]
        EDGE[Ingress / API Gateway]
        AUTH[Authentication and OIDC]
        FED[Identity Federation]
        TENANT[Tenant Management]
        APPM[Application Management]
        AUTHZ[Authorization Engine]
        TOKEN[Token Service]
        SESSION[Session Management]
        AUDIT[Audit Service]
        ADMIN[Platform Administration]
    end

    ENTRA[Microsoft Entra ID]
    DB[(PostgreSQL 15)]
    REDIS[(Redis)]
    VAULT[HashiCorp Vault]

    USER --> APP
    APP --> EDGE
    EDGE --> AUTH
    AUTH --> FED
    FED --> ENTRA
    AUTH --> TENANT
    AUTH --> APPM
    AUTH --> AUTHZ
    AUTH --> TOKEN
    TOKEN --> SESSION
    TOKEN --> VAULT
    TENANT --> DB
    APPM --> DB
    AUTHZ --> DB
    SESSION --> DB
    AUTHZ --> REDIS
    AUDIT --> DB
    ADMIN --> AUDIT

    APP -->|Access token| API
    API -->|Cached JWKS| TOKEN
```

## 3.2 Component responsibilities

| Component | Responsibility |
|---|---|
| Ingress | TLS termination, routing and request protection |
| Authentication | Authorization transaction and login orchestration |
| Identity federation | External IdP discovery and token validation |
| Tenant management | Tenant lifecycle and configuration |
| Application management | Global application registration |
| Authorization engine | Tenant membership, application access and API grants |
| Token service | Authorization codes, JWT and refresh tokens |
| Session management | Session lifecycle and revocation |
| Audit service | Administrative and security event recording |
| Platform administration | Centrally controlled administrative access |
| PostgreSQL | Durable system of record |
| Redis | Cache and temporary coordination |
| Vault | Private signing-key custody and secrets |

---

# 4. Deployment Architecture

## 4.1 Deployment topology

Deploy Central IAM as a modular monolith initially.

```mermaid
flowchart TB
    CLIENT[Browser / Enterprise Applications]
    LB[Load Balancer]
    ING[Ingress Controller]

    subgraph K8S[Kubernetes Cluster]
        subgraph IAM[Central IAM Namespace]
            P1[IAM Pod 1]
            P2[IAM Pod 2]
            P3[IAM Pod 3]
            WORKER[Background Worker]
        end

        subgraph DATA[Data Namespace]
            REDIS[(Redis)]
            PG[(PostgreSQL HA)]
        end
    end

    VAULT[Vault Cluster]
    ENTRA[Microsoft Entra ID]
    MON[Prometheus / Grafana / Log Platform]

    CLIENT --> LB
    LB --> ING
    ING --> P1
    ING --> P2
    ING --> P3

    P1 --> PG
    P2 --> PG
    P3 --> PG

    P1 --> REDIS
    P2 --> REDIS
    P3 --> REDIS

    P1 --> VAULT
    P2 --> VAULT
    P3 --> VAULT

    P1 --> ENTRA
    P2 --> ENTRA
    P3 --> ENTRA

    P1 --> MON
    P2 --> MON
    P3 --> MON
```

## 4.2 Production deployment recommendations

| Component | Deployment recommendation |
|---|---|
| IAM application | Minimum two replicas; three preferred for HA |
| Background worker | Independently scalable deployment |
| PostgreSQL | HA configuration with tested failover |
| Redis | HA or managed deployment according to cache availability requirements |
| Vault | HA configuration |
| Ingress | Redundant controller deployment |
| Observability | Centralized metrics, logs and traces |
| Secrets | Vault integration |
| Network | Kubernetes NetworkPolicies |
| Deployment | Helm with environment-specific values |

The actual replica count and sizing must be established through load testing and availability requirements.

## 4.3 Network boundaries

Separate the following network paths:

1. Public ingress to IAM.
2. IAM application to PostgreSQL.
3. IAM application to Redis.
4. IAM application to Vault.
5. IAM application to Entra ID.
6. Monitoring and logging traffic.

Only required paths should be permitted.

Do not expose PostgreSQL, Redis or Vault management endpoints publicly.

---

# 5. Application Architecture

## 5.1 Architectural pattern

Use a modular monolith with clean domain boundaries.

The architecture will follow:

- API layer
- Application/service layer
- Domain layer
- Infrastructure layer

Protocol implementation must be separated from general business logic.

## 5.2 Recommended repository structure

```text
central-iam/
│
├── app/
│   ├── main.py
│   │
│   ├── core/
│   │   ├── config.py
│   │   ├── database.py
│   │   ├── redis.py
│   │   ├── logging.py
│   │   ├── exceptions.py
│   │   ├── lifecycle.py
│   │   └── constants.py
│   │
│   ├── api/
│   │   ├── dependencies.py
│   │   ├── error_handlers.py
│   │   └── v1/
│   │       ├── admin/
│   │       ├── oidc/
│   │       └── health/
│   │
│   ├── domains/
│   │   ├── tenants/
│   │   ├── applications/
│   │   ├── identity_providers/
│   │   ├── principals/
│   │   ├── memberships/
│   │   ├── authorization/
│   │   ├── sessions/
│   │   ├── tokens/
│   │   ├── platform_admin/
│   │   └── audit/
│   │
│   ├── protocols/
│   │   ├── oauth2/
│   │   │   ├── authorization.py
│   │   │   ├── token.py
│   │   │   ├── pkce.py
│   │   │   └── revocation.py
│   │   └── oidc/
│   │       ├── discovery.py
│   │       ├── claims.py
│   │       ├── id_token.py
│   │       └── userinfo.py
│   │
│   ├── integrations/
│   │   ├── entra/
│   │   │   ├── client.py
│   │   │   ├── discovery.py
│   │   │   ├── authorization.py
│   │   │   └── token_validator.py
│   │   └── vault/
│   │       ├── client.py
│   │       └── signing_keys.py
│   │
│   ├── infrastructure/
│   │   ├── persistence/
│   │   ├── cache/
│   │   ├── cryptography/
│   │   └── messaging/
│   │
│   ├── middleware/
│   │   ├── correlation_id.py
│   │   ├── request_context.py
│   │   └── security_headers.py
│   │
│   └── workers/
│       ├── audit_export.py
│       └── maintenance.py
│
├── database/
│   ├── migrations/
│   └── schema/
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── contract/
│   ├── security/
│   └── performance/
│
├── deployment/
│   ├── docker/
│   ├── helm/
│   └── kubernetes/
│
├── docs/
├── scripts/
├── pyproject.toml
├── Dockerfile
├── .env.example
└── README.md
```

## 5.3 Module responsibilities

| Module | Responsibility |
|---|---|
| tenants | Tenant lifecycle and configuration |
| applications | Global application registrations, credentials, tenant access and user assignments |
| identity_providers | Tenant-specific IdP configuration and home-realm discovery |
| principals | Global internal user and service identities |
| memberships | Tenant membership lifecycle, pre-provisioning and JIT |
| authorization | Global API catalog, tenant grants and the authorization decision |
| sessions | SSO sessions, application sessions, logout and back-channel delivery |
| tokens | Code, access and refresh token lifecycle |
| platform_admin | Central administrative assignments |
| audit | Immutable event recording |

Domain modules must not directly depend on HTTP request objects.

Database access must go through repositories or well-defined persistence interfaces.

---

# 6. Multi-Tenant Identity Model

## 6.1 Tenant architecture

Central IAM will use a shared deployment and shared database model.

Every tenant has its own configuration and authorization boundary.

```mermaid
flowchart TB
    IAM[Central IAM]
    IAM --> T1[Tenant A]
    IAM --> T2[Tenant B]
    IAM --> T3[Tenant C]

    T1 --> A1[Application access + grants]
    T1 --> I1[Entra Configuration]
    T1 --> M1[Memberships]

    T2 --> A2[Application access + grants]
    T2 --> I2[Entra Configuration]
    T2 --> M2[Memberships]

    T3 --> A3[Application access + grants]
    T3 --> I3[Entra Configuration]
    T3 --> M3[Memberships]
```

## 6.2 Global principal identity

A principal represents an internal identity.

The principal identifier must remain stable even when the user changes email, UPN or external identity provider.

External identity mapping must use:

- Trusted tenant-specific issuer.
- Immutable subject identifier. For Entra this is `oid`, never the pairwise `sub`.
- Identity provider configuration.
- Internal principal identifier.

Never use email or UPN as the identity key. In the MVP, one Entra directory maps to one tenant and principals are not linked across tenants (ADR-019).

## 6.3 Global application registration

An application is registered globally.

The application can be enabled for one or more tenants through `application_tenant_access`.

The model must preserve these distinctions:

- Application registration: global.
- Redirect URI: global application configuration.
- Tenant application access: tenant-specific.
- Tenant IdP: tenant-specific.
- Tenant membership: tenant-specific.
- Per-application user assignment: tenant-specific, optional.
- API resource and scope catalog: global (platform-registered).
- Resource and scope grants: tenant-specific.

A globally registered application must not automatically have access to every tenant.

## 6.4 Authorization decision

The issuance decision is the 11-step check in SDD §3.2 (tenant, application, tenant access, IdP, principal, membership, assignment, resource, resource grant, scope grants, policy/assurance). It runs at authorization, SSO reuse and every refresh, and must fail closed.

---

# 7. Authentication Architecture

## 7.1 Supported authentication flow

Initial authentication will use:

**OAuth 2.0 Authorization Code Flow with PKCE S256 and OpenID Connect.**

Microsoft Entra ID is the initial upstream identity provider.

## 7.2 End-to-end authentication sequence

```mermaid
sequenceDiagram
    participant U as User
    participant A as Enterprise Application
    participant I as Central IAM
    participant E as Microsoft Entra ID
    participant DB as PostgreSQL
    participant V as Vault

    U->>A: Open application
    A->>I: Authorization request + PKCE S256 + resource (+ tenant_hint/login_hint)
    I->>DB: Validate application, redirect URI and tenant access
    alt Reusable SSO session
        I->>DB: Re-check full authorization decision and assurance/freshness
    else
        I->>E: Redirect to tenant-specific Entra authority (upstream PKCE, state, nonce)
        E->>U: Authenticate user (Conditional Access)
        U->>E: Complete authentication
        E->>I: Authorization response (callback, transaction cookie)
        I->>E: Redeem upstream code (certificate assertion via Vault + PKCE verifier)
        E->>I: ID token
        I->>I: Validate ID token (issuer, tid, oid, nonce) and transaction
        I->>DB: Resolve (issuer, oid) → principal; membership per mode
        I->>DB: Evaluate authorization; create/rotate SSO session
    end
    I->>DB: Create application session + authorization code digest
    I->>A: Return authorization code + state + iss
    A->>I: Redeem authorization code (client auth + PKCE verifier)
    I->>DB: Consume code atomically; create refresh family
    I->>V: Sign ID token and access token (RS256)
    I->>A: ID token (when openid requested) + access token + refresh token (if issued)
```

Tokens are signed only at the token endpoint. See SDD §4 for the authoritative flow.

## 7.3 Authorization transaction validation

Central IAM must validate:

- Registered client.
- Exact redirect URI.
- Response type.
- Allowed scopes.
- PKCE challenge and method.
- State.
- Nonce.
- Tenant context.
- Application access.
- Authentication transaction lifetime.

Use high-entropy, single-use transaction values.

Browser-provided tenant IDs are not trusted authorization evidence.

## 7.4 Entra ID validation

Validate the upstream ID token:

- Signature.
- Trusted issuer.
- Expected audience.
- Expiration.
- Not-before.
- Tenant ID.
- Nonce.
- Allowed signing algorithm.
- Expected authentication transaction.
- Immutable subject.

Use trusted Entra discovery and signing-key metadata. Do not fetch arbitrary token-supplied key URLs.

Do not treat an upstream access token as an ID token.

---

# 8. Authentication Assurance and MFA

Entra Conditional Access is responsible for primary authentication and MFA enforcement.

Central IAM must interpret the authentication evidence returned by the configured provider.

Assurance levels (ADR-022, SDD §5.2):

| Level | Meaning |
|---|---|
| `UNKNOWN` | Evidence unavailable, unmapped or unverified |
| `SINGLE_FACTOR` | Verified single-factor authentication |
| `MFA` | Verified multi-factor authentication (mapped Conditional Access authentication context or verified `amr`) |
| `PHISHING_RESISTANT_MFA` | Verified phishing-resistant authentication strength |

Policy evaluation compares the level and freshness with the requirement and returns `SATISFIED`, `NOT_SATISFIED` or `UNKNOWN`. Only `SATISFIED` allows the request.

`UNKNOWN` never satisfies an MFA-required policy. Do not infer MFA merely because a user authenticated successfully.

The per-tenant mapping from `acrs` authentication-context IDs to levels lives on the IdP record. The Entra claim behaviour is a verification gate before Sprint 2 exit.

---

# 9. OAuth 2.0 and OpenID Connect API Design

## 9.1 Protocol endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/iam/.well-known/openid-configuration` | Provider metadata |
| GET | `/.well-known/oauth-authorization-server/iam` | RFC 8414 metadata (same content) |
| GET | `/iam/authorize` | Start authorization (SSO reuse, home-realm discovery) |
| GET | `/iam/callback/entra` | Upstream Entra callback |
| POST | `/iam/token` | Authorization code, refresh token, client credentials |
| GET | `/iam/jwks` | Public signing keys |
| GET/POST | `/iam/userinfo` | OIDC UserInfo |
| POST | `/iam/revoke` | RFC 7009 refresh-token revocation |
| POST | `/iam/introspect` | RFC 7662, registered resource-server clients only |
| GET/POST | `/iam/logout` | RP-Initiated Logout 1.0 |

These protocol endpoints are not ordinary JSON CRUD APIs.

Implement correct OAuth/OIDC content types, request parameters, response fields and error semantics.

## 9.1.1 Canonical base URL and path conventions

Use one canonical public origin per environment, for example
`https://iam.example.com`, with the Central IAM issuer set to
`https://iam.example.com/iam`. The issuer is an exact protocol identifier:
publish that exact value in discovery and tokens, and require exact issuer
matching by clients and resource servers. Do not add a trailing slash or
change the issuer path after clients have been configured.

Use `/iam` as the stable external base path for protocol and operational
routes, and `/iam/api/v1` for Central IAM's custom JSON management APIs.
OIDC discovery is `/iam/.well-known/openid-configuration`, formed by appending
the standard well-known suffix to the path-bearing issuer. The discovery
document must publish the complete externally reachable HTTPS endpoint URLs.
Keep OAuth/OIDC protocol routes out of the custom `/api/v1` namespace.

| Route class | Base/path | Examples |
|---|---|---|
| OIDC discovery | `/iam` issuer path | `/iam/.well-known/openid-configuration` |
| OIDC/OAuth protocol | `/iam` | `/iam/authorize`, `/iam/token`, `/iam/jwks`, `/iam/userinfo`, `/iam/revoke`, `/iam/logout` |
| Custom management API | `/iam/api/v1` | `/iam/api/v1/admin/tenants`, `/iam/api/v1/admin/applications` |
| Liveness/readiness | `/iam/health` | `/iam/health/live`, `/iam/health/ready` |
| Metrics | `/iam/metrics` | Internal/monitoring-network access only |

Health and metrics routes must not expose tenant data, credentials, detailed
dependency diagnostics or other sensitive configuration. Liveness should
report process health; readiness should indicate whether the instance can
safely serve its required traffic. Do not make external IdP availability a
liveness condition.

## 9.2 Authorization endpoint

`GET /iam/authorize`

Supported parameters include:

- `client_id`
- `response_type`
- `redirect_uri`
- `scope`
- `state`
- `nonce`
- `code_challenge`
- `code_challenge_method` (must be `S256`)
- `resource` (RFC 8707; one or more)
- `prompt` (`none` | `login`), `max_age`, `login_hint`
- `tenant_hint` (routing hint only; ADR-021)

The response to the redirect URI includes `code`, `state` and `iss` (RFC 9207).

## 9.3 Token endpoint

`POST /iam/token`

For authorization-code exchange:

- `grant_type=authorization_code`
- `code`
- `redirect_uri`
- `client_id`
- `code_verifier`
- `resource` (required if more than one resource was authorized)
- Client authentication per ADR-025 (`client_assertion_type` + `client_assertion`, mTLS, or HTTP Basic).

For refresh:

- `grant_type=refresh_token`
- `refresh_token`
- Optional `resource` and `scope` (down-scoping within the original grant only)
- Client authentication for confidential clients.

For client credentials (`SERVICE` only):

- `grant_type=client_credentials`
- `resource` (required)
- `scope`
- Client authentication (`private_key_jwt` or mTLS).

Use `application/x-www-form-urlencoded` for OAuth token requests. Responses set `Cache-Control: no-store`.

## 9.4 Administrative API conventions

Use `/iam/api/v1/admin/...` for management APIs. Tenant-owned configuration routes must be nested under the tenant resource.

Examples:

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/iam/api/v1/admin/tenants` | Create tenant |
| GET | `/iam/api/v1/admin/tenants` | List tenants |
| GET | `/iam/api/v1/admin/tenants/{id}` | Get tenant |
| PATCH | `/iam/api/v1/admin/tenants/{id}` | Update tenant |
| POST | `/iam/api/v1/admin/applications` | Register application |
| GET | `/iam/api/v1/admin/applications` | List applications |
| PUT | `/iam/api/v1/admin/tenants/{tenant_id}/applications/{app_id}` | Enable tenant access |
| PATCH | `/iam/api/v1/admin/tenants/{tenant_id}/applications/{app_id}` | Change tenant application-access status (retain lifecycle record) |
| POST | `/iam/api/v1/admin/tenants/{tenant_id}/identity-providers` | Configure tenant IdP |
| POST | `/iam/api/v1/admin/tenants/{tenant_id}/memberships` | Pre-provision membership by Entra `oid` (single or bulk) |
| PUT | `/iam/api/v1/admin/tenants/{tenant_id}/applications/{app_id}/assignments/{membership_id}` | Assign a member to an application |
| POST | `/iam/api/v1/admin/applications/{app_id}/credentials` | Add/rotate a client credential |
| POST | `/iam/api/v1/admin/api-resources` | Register a global API resource and scopes |
| POST | `/iam/api/v1/admin/tenants/{tenant_id}/grants` | Create tenant application/resource/scope grants |
| POST | `/iam/api/v1/admin/tenants/{tenant_id}/sessions/revoke` | Revoke sessions for a principal or tenant |
| GET | `/iam/api/v1/admin/audit-events` | Search authorized audit events |

For MVP, administrative APIs are restricted to authorized platform administrators (ADR-029). Callers present a Central IAM access token for the admin API audience. Every request re-checks the caller's platform-admin assignment online. High-impact operations require `auth_time` within 15 minutes. Tenant-delegated administration is deferred until a separate tenant-admin authorization and data model is approved.

## 9.5 API standards

All management APIs must support:

- Consistent request and response schemas.
- Structured error responses.
- Pagination.
- Filtering and sorting with allowlists.
- Correlation IDs.
- Optimistic concurrency: Reads return `ETag: "<version>"`; updates must send `If-Match` with it. A missing header returns `428 Precondition Required` and a stale version `412 Precondition Failed` (RFC 9110).
- Pagination: opaque keyset cursors (`?cursor=`, `limit` ≤ 100) over allowlisted sort columns.
- Create idempotency: natural keys (`tenant_key`, `domain`, …) are unique, so a repeated create returns `409` rather than a duplicate.
- Idempotency for appropriate create operations.
- Strict input validation.
- Authorization at both resource and object levels.

Never expose internal exception traces or secret values.

---

# 10. Central IAM Token Architecture

## 10.1 OIDC ID token

When the `openid` scope is requested and the OIDC authorization flow succeeds, Central IAM must issue an ID token to the registered OIDC client. The ID token audience is the client ID, its subject is the stable internal principal ID, and it contains the validated nonce and required authentication context. It must be validated by the OIDC client and must never be accepted by resource APIs as an access token.

## 10.2 Access token

Central IAM issues its own signed JWT access tokens.

The access-token contract is RFC 9068 and is defined authoritatively in SDD §7.3 (ADR-024):

- Header: `alg: RS256`, `typ: at+jwt`, `kid`.
- Claims: `iss`, `sub`, `aud` (a **single string**), `client_id`, `tenant_id`, `scope` (space-delimited), `iat`, `exp`, `jti`; for human tokens also `auth_time`, `acr`, `sid`.
- There is no `token_use` claim. Token type is carried by the `typ` header.

Never accept an ID token as an API access token.

## 10.3 Lifetimes

Defaults and platform maximums are fixed in SDD §7.3.1. Access tokens default to 5 minutes (15 minutes maximum). Refresh-token families can never outlive the SSO session's absolute lifetime.

## 10.4 Refresh-token architecture

Refresh tokens must:

- Be opaque and high entropy.
- Be returned only to the intended client.
- Be stored as keyed digests.
- Rotate on each successful use.
- Be bound to the session and token family.
- Support revocation.
- Detect replay.
- Have defined absolute and idle expiry.

Rotation must use an atomic database transaction.

Only one concurrent use of a refresh token may succeed.

If a consumed token is reused, execute the configured replay response, including token-family/session revocation where required.

## 10.5 JWT validation at APIs

Protected APIs must validate locally:

1. Signature.
2. Trusted issuer.
3. Exact audience.
4. Expiration.
5. Not-before.
6. Allowed algorithm.
7. Header `typ` exactly `at+jwt`.
8. Tenant context.
9. Required scopes.
10. Object-level authorization.

JWKS should be cached with a controlled refresh policy.

If an unknown `kid` is encountered, refresh trusted JWKS once and reject if the key remains unknown.

Do not call token introspection synchronously for every normal API request.

For high-risk operations requiring immediate revocation, define an additional online authorization or session-status check.

---

# 11. Signing Key Management

## 11.1 Key architecture

Private signing keys must remain in Vault, KMS or HSM.

PostgreSQL may store:

- Key identifier.
- Algorithm.
- Public JWK.
- Key state.
- Creation time.
- Activation time.
- Retirement time.
- External Vault key reference.

Never store private signing material in PostgreSQL or application source code.

## 11.2 Key rotation

Implement:

- Planned rotation.
- Public-key overlap.
- Retirement of old keys.
- Emergency compromise response.
- Key-access audit.
- Recovery procedures.

All IAM instances must obtain signing capability through the approved key-management integration.

The application must not silently fall back to an insecure locally generated production key.

---

# 12. Authorization Architecture

## 12.1 MVP authorization model

The first release will use:

- Tenant membership.
- Global application registration.
- Tenant application access.
- API resources.
- Scopes.
- Tenant-specific grants.
- Authentication assurance requirements.
- Platform administration assignments.

Full tenant RBAC and tenant-delegated administration are deferred.

## 12.2 Where each check runs

Membership, tenant access, assignment and grant status are checked by **Central IAM** when it issues tokens (SDD §3.2), at authorization, SSO reuse and refresh. **Resource APIs** validate tokens locally and cannot see that state. They check only what the token and their own data prove:

```mermaid
flowchart TD
    START[API request]
    JWT["Validate JWT: RS256, kid from trusted JWKS, iss, typ at+jwt, exp/nbf ±60s"]
    AUD[aud equals this API's audience]
    TENANT[tenant_id present and allowed for this API]
    SCOPE[Required scope present]
    ACR[acr / auth_time meet operation requirement]
    RISK{High-risk operation?}
    INTRO["Introspect: session, membership and access still active"]
    OBJECT[Object belongs to tenant_id and business authorization passes]
    ALLOW[Allow]
    DENY[Deny]

    START --> JWT
    JWT -->|Invalid| DENY
    JWT --> AUD
    AUD -->|Mismatch| DENY
    AUD --> TENANT
    TENANT -->|Invalid| DENY
    TENANT --> SCOPE
    SCOPE -->|Missing| DENY
    SCOPE --> ACR
    ACR -->|Insufficient| DENY
    ACR --> RISK
    RISK -->|Yes| INTRO
    RISK -->|No| OBJECT
    INTRO -->|Inactive| DENY
    INTRO --> OBJECT
    OBJECT -->|Denied| DENY
    OBJECT --> ALLOW
```

Insufficient `acr`/`auth_time` returns `401` with `WWW-Authenticate: Bearer error="insufficient_user_authentication"` (RFC 9470), so the client can step up.

### 12.3 Service-to-service authorization boundary

Client Credentials is limited to `SERVICE` applications (ADR-026). Each one is bound to exactly one tenant and one dedicated service principal, authenticates with `private_key_jwt` or mTLS, must name a `resource`, and receives only that tenant's approved scopes for that resource. It never creates a session, ID token or refresh token. The data model is defined in DDD v3.0 §14.

## 12.4 Future authorization capabilities

Later phases may introduce:

- Roles.
- Permission catalog.
- Role-to-scope mapping.
- Group-based authorization.
- Delegated tenant administration.
- Attribute-based policies.
- Policy decision point/service.
- Fine-grained resource authorization.

Do not add these tables to the MVP simply because they may be useful later.

---

# 13. Database Architecture

## 13.1 Source of truth

PostgreSQL 15 is the authoritative persistent store.

Redis is only used for:

- Cache.
- Temporary coordination.
- Rate-limit counters.
- Short-lived state where durability is not required.
- Performance optimization.

Do not make Redis the only store for sessions, refresh-token lifecycle or authorization grants.

## 13.2 Existing database baseline

The DDL baseline is `iam_api/migrations/000_roles.sql` to `010_functions_and_grants.sql`. It was rewritten to DDD v3.0 and verified against fresh PostgreSQL 15.20 databases on 28 November 2026: it applies cleanly and repeatably, and 58 security and integrity checks pass under the runtime role. See DDD §1 and §11. Run `iam_api/scripts/verify_ddl.sh --fresh` after every DDL change.

Before freezing it, verify:

- Actual table and partition inventory.
- Runtime role privileges.
- RLS enabled and forced status.
- Policy coverage.
- Tenant consistency constraints.
- Audit immutability.
- Actor attribution.
- Token lifecycle constraints.
- Migration repeatability.
- Backup and restore.

A successful migration run does not demonstrate that these controls work.

## 13.3 Tenant isolation

Implement tenant isolation through:

1. Application-level authorization.
2. Tenant-scoped repository queries.
3. PostgreSQL RLS.
4. Composite foreign-key constraints where appropriate.
5. Object-level authorization.

Tenant context should be transaction-local and established before any tenant-scoped database access.

Connection-pool reuse must be tested to ensure that tenant context does not leak between requests.

The runtime database role must not own the protected tables, be superuser or have `BYPASSRLS`.

## 13.4 Database role model

Recommended roles:

| Role | Responsibility |
|---|---|
| `central_iam_owner` | `NOLOGIN` schema/table/function owner |
| `central_iam_migrator` | Controlled DDL role used only by release pipeline |
| `central_iam_runtime` | Least-privilege application DML; `EXECUTE` on audit and lookup functions; no ownership, superuser, `BYPASSRLS` or direct event writes |
| `central_iam_audit_writer` | `NOLOGIN` owner of the `SECURITY DEFINER` event functions (ADR-027) |
| `central_iam_audit_reader` | Read-only audit access for approved auditors/services |
| `central_iam_export_worker` | Read pending outbox and update delivery state only |
| `central_iam_partition_manager` | Controlled partition creation and retention operations |

The actual grants must be derived from the SQL schema and tested.

Do not grant broad database privileges to the runtime role. The application must never connect as the schema owner or a superuser in any environment, including local development, because that bypasses RLS and invalidates isolation tests.

## 13.5 Audit design

All administrative mutations must capture:

- Actor principal.
- Tenant context where applicable.
- Action.
- Target type.
- Target identifier.
- Before/after values or safe change summary.
- Timestamp.
- Correlation ID.
- Request metadata.
- Outcome.

Sensitive data, passwords, tokens and private secrets must not be logged.

Audit records must be append-only through restricted database privileges and appropriate controls.

Write events only through `central_iam.record_audit_event(...)` / `record_auth_event(...)` inside the business transaction (ADR-027). Use a transactional outbox for reliable export to external audit infrastructure.

Actor identity must be derived from verified server-side authentication context, never from the request payload.

---

# 14. Platform Administration

Platform administration is separate from tenant membership.

For MVP (ADR-029, SDD §13):

- Platform administrators authenticate through the reserved **platform tenant** and its dedicated Entra directory. They need an active platform-tenant membership **and** an active `platform_admin_assignments` row.
- Fixed roles `PLATFORM_ADMIN`, `SECURITY_ADMIN` and `AUDITOR` follow the permission matrix in SDD §13.3. There is no self-assignment, and assignment changes need a proposer and a different approver.
- The admin API is a registered resource. Every request re-checks the assignment online.
- All admin access requires assurance ≥ `MFA`. High-impact operations require `auth_time` within 15 minutes.
- The initial administrators are created by the one-time bootstrap job (`python -m app.ops.bootstrap`). Outside local it requires at least two people, with `PLATFORM_ADMIN` and `SECURITY_ADMIN` held by different administrators (ADR-029).
- Do not introduce `SUPER_ADMIN` as an undocumented universal bypass role.
- Audit all administrative actions.

A future permission catalog and delegated administration model can be added without making them prerequisites for the initial release.

Break-glass access must be designed as an explicit operational capability before production; it must not be implemented as an undocumented administrator bypass.

---

# 15. Security Architecture

## 15.1 Application security

Mandatory controls:

- Strict input validation.
- Parameterized database queries.
- No open redirects.
- CSRF protection for browser-based state-changing operations.
- Secure cookie attributes where cookies are used.
- Appropriate CORS allowlists.
- Rate limiting.
- Request-size limits.
- Secure response headers.
- No sensitive values in URLs or logs.
- Safe error responses.
- Dependency vulnerability scanning.
- Static analysis and software composition analysis.

## 15.2 Authentication security

Mandatory controls:

- Authorization Code Flow.
- PKCE S256.
- State and nonce validation.
- Exact redirect URI matching.
- Single-use authorization codes.
- Trusted issuer validation.
- Strict audience validation.
- Token expiry validation.
- Signing algorithm allowlist.
- Replay protection.
- Client authentication according to client type.
- Secure session management.

## 15.3 Secret management

- Store application secrets in Vault.
- Rotate credentials according to policy.
- Use Kubernetes workload identity or another authenticated Vault integration.
- Avoid static Vault credentials in container images.
- Never commit production secrets.
- Never expose signing keys through debug endpoints.

## 15.4 Supply-chain security

The CI pipeline must include:

- Dependency scanning.
- SAST.
- Secret scanning.
- Container image scanning.
- SBOM generation.
- Image signing and provenance verification where supported.
- Pinned production dependencies.
- Controlled release promotion.

---

# 16. Observability and Operational Monitoring

## 16.1 Logging

Use structured JSON logs.

Recommended fields:

- Timestamp.
- Severity.
- Service.
- Environment.
- Correlation ID.
- Request ID.
- Tenant ID where safe.
- Principal ID where safe.
- Operation.
- Outcome.
- Duration.

Never log raw authorization codes, access tokens, refresh tokens, client secrets or private key material.

## 16.2 Metrics

Track:

- Authentication success and failure.
- Entra federation latency.
- Token issuance rate.
- Token validation failures.
- Refresh rotation failures.
- Refresh replay detections.
- Authorization denials.
- Tenant-level request volume.
- PostgreSQL connection usage.
- Redis latency and availability.
- Vault signing latency and errors.
- API latency and error rate.

## 16.3 Distributed tracing

Propagate correlation and trace context across:

- Ingress.
- IAM application.
- Entra integration.
- PostgreSQL operations.
- Vault operations.
- Background workers.

Use OpenTelemetry instrumentation.

Avoid high-cardinality labels containing principal IDs, tokens or sensitive tenant information.

## 16.4 Alerts

Create alerts for:

- Abnormal login failures.
- Refresh-token replay.
- Unknown signing-key identifiers.
- Vault signing failures.
- PostgreSQL connection exhaustion.
- RLS or authorization failures above expected thresholds.
- Audit export backlog.
- Excessive token issuance errors.
- Unexpected application access changes.

---

# 17. API Error and Versioning Standards

Administrative APIs should use a consistent structured error format.

Example:

```json
{
  "type": "https://iam.example.com/errors/forbidden",
  "title": "Forbidden",
  "status": 403,
  "code": "TENANT_ACCESS_DENIED",
  "detail": "The requested operation is not permitted.",
  "correlation_id": "request-correlation-id"
}
```

Use stable machine-readable error codes.

Do not disclose whether a sensitive principal or external identity exists when that would enable account enumeration.

Use `/iam/api/v1` as the base path for custom JSON APIs, including management
routes such as `/iam/api/v1/admin/...`. OAuth/OIDC protocol routes use the
stable `/iam` prefix and are not versioned through this custom API prefix.

Protocol endpoints should follow their relevant standards and must not be changed into custom JSON-only interfaces.

---

# 18. Development and Technology Stack

| Layer | Technology |
|---|---|
| Programming language | Python 3.12 |
| Web framework | FastAPI |
| Validation | Pydantic v2 |
| ORM | SQLAlchemy 2.x |
| Database | PostgreSQL 15 |
| Migration | Plain SQL DDL in `iam_api/migrations/` applied by `psql` (baseline 000–010; forward scripts 011+ once a shared environment holds data). Adopt a migration runner only through an ADR. |
| Project tooling | uv (`iam_api/pyproject.toml`) |
| Cache | Redis |
| HTTP client | HTTPX |
| Cryptography | Maintained JOSE and cryptographic libraries; must support RS256 via external (Vault) signing, `at+jwt`, `private_key_jwt` verification and logout tokens (Sprint 1 library review gate) |
| Identity provider | Microsoft Entra ID |
| Secret management | HashiCorp Vault |
| Testing | Pytest |
| Integration testing | Testcontainers |
| API specification | OpenAPI |
| Metrics | Prometheus |
| Dashboards | Grafana |
| Tracing | OpenTelemetry |
| Containerization | Docker |
| Orchestration | Kubernetes |
| Packaging | Helm |
| CI/CD | Organization-approved pipeline platform |

Library selection must include a maintenance and security review. Do not choose a library solely because it has a convenient API.

---

# 19. Testing Strategy

## 19.1 Unit tests

Test:

- Tenant resolution.
- Application access.
- Principal mapping.
- Membership evaluation.
- Authorization decisions.
- PKCE.
- Token claim construction.
- Assurance mapping.
- Error handling.

## 19.2 Integration tests

Test against real PostgreSQL and Redis test instances.

Include:

- Database transactions.
- Connection-pool reuse.
- RLS.
- Foreign-key constraints.
- Audit recording.
- Token rotation.
- Concurrent refresh requests.
- Redis failure behavior.

## 19.3 Security tests

Mandatory negative scenarios:

1. Cross-tenant access.
2. Inactive tenant.
3. Inactive application.
4. Disabled tenant application access.
5. Inactive principal.
6. Revoked membership.
7. Invalid issuer.
8. Wrong audience.
9. Expired token.
10. ID token used as access token.
11. Invalid signature.
12. Unknown signing key.
13. Authorization-code replay.
14. Invalid PKCE verifier.
15. Redirect URI mismatch.
16. State mismatch.
17. Nonce mismatch.
18. Refresh-token replay.
19. Concurrent refresh redemption.
20. Actor spoofing.
21. RLS bypass attempts using the runtime role.
22. Cross-tenant foreign-key inconsistencies.
23. Lookup by Entra `sub` or email instead of `oid` (must not resolve).
24. ID token from the wrong `tid`, or a second tenant claiming an existing issuer.
25. Guest user when the tenant policy disallows guests; missing `acct` claim.
26. JIT login without the required app role.
27. Unassigned member when assignment is required (authorize, SSO reuse, refresh).
28. SSO reuse across tenants; `prompt=none` without a session; `max_age` exceeded.
29. Logout with an unregistered `post_logout_redirect_uri` (no redirect); back-channel delivery retry.
30. `private_key_jwt` with wrong `aud`, expired assertion or replayed `jti`.
31. Token request for a resource not authorized, or scopes from another resource.
32. Access token with `typ` ≠ `at+jwt` or multiple audiences.
33. `client_credentials` attempt by a non-`SERVICE` client.
34. Platform-admin request after assignment revocation; high-impact action with stale `auth_time`.
35. Audit function called with a spoofed actor; direct event-table write by runtime.

## 19.4 Performance tests

Measure:

- Authorization endpoint latency.
- Token endpoint latency.
- Token issuance throughput.
- Refresh rotation throughput.
- JWKS response latency.
- Protected API validation overhead.
- PostgreSQL connection utilization.
- Vault signing latency.
- Behavior under dependency failures.

Define numerical targets after establishing workload, user concurrency, expected throughput and availability requirements.

## 19.5 Recovery tests

Test:

- PostgreSQL failover.
- PostgreSQL restore.
- Redis outage.
- Vault unavailability.
- Entra ID outage.
- IAM pod restart.
- Signing-key rotation.
- Audit export outage.
- Deployment rollback.

---

# 20. Development Roadmap

This is the single delivery roadmap (ADR-034). The verification gates in the ADR register §3 are part of the named sprints' exit criteria.

## Sprint 0 — Architecture and foundation

Deliverables:

- Final repository structure.
- Application bootstrap, configuration management, logging and exception handling.
- PostgreSQL and Redis connections. The app connects as `central_iam_runtime` in every environment, including local development.
- DDL baseline 000–010 per DDD v3.0 §11, with `apply_ddl.sh` / `verify_ddl.sh`. **Done (28 November 2026).**
- A database session layer that opens a transaction, calls `central_iam.set_request_context()` and never reuses context outside the transaction.
- Health endpoints.
- **Local quality gates (no CI yet; container image scan and SBOM, e.g. Trivy + Syft, still to add per §15.4).** One local command (for example `uv run` tasks or a Makefile) runs: format/lint, type check, unit tests, integration tests against Docker PostgreSQL/Redis, the DDL check (`verify_ddl.sh --fresh`), dependency audit and secret scan. When a CI platform is available, the pipeline runs the same commands.
- Partition maintenance is **not needed for local development** (the baseline has more than 12 months of runway). Schedule `ensure_event_partitions(3)` with runway alerts before the first shared environment (ADR-028).

Acceptance criteria:

- Application starts reliably.
- Runtime database role verified: not owner, not superuser, no `BYPASSRLS`, no direct event-table writes. Met by the DDL checks; to be confirmed by the app connecting as runtime.
- RLS cross-tenant tests pass under the runtime role. Met by the DDL checks.
- Event-partition runway ≥ 12 months. Met (399 days).
- Health endpoints behave correctly.
- The local quality-gate command passes from a clean checkout.

## Sprint 1 — Platform administration, tenant and application management

Deliverables:

- Bootstrap job (`python -m app.ops.bootstrap`): platform tenant, policy, IdP and initial administrators, at least two outside local (ADR-029).
- Admin API authentication: Central IAM access token for the admin audience (dev-signed until Sprint 3), with the online assignment check and fixed role matrix.
- Tenant, domain (with verification) and policy CRUD (membership mode, guests, assurance, lifetimes).
- IdP configuration CRUD (`tid`, issuer, authority, assurance context map).
- Membership pre-provisioning by Entra `oid`, single and bulk.
- Global application registration: types per ADR-025, redirect/post-logout URIs, credentials with rotation.
- Tenant application access and per-application user assignments.
- Global API resource/scope catalog and tenant grants.
- Audit recording through `record_audit_event`.
- Platform-admin assignment API: propose (`PLATFORM_ADMIN`), approve (a different `SECURITY_ADMIN`), revoke; high-impact; no self-grant or self-approval (ADR-029).
- Signing-key management API (`SECURITY_ADMIN`, high-impact): list, publish, activate (24 h publish lead), retire, mark compromised; every transition audited and recorded in `key_rotation_events`.
- Session revocation API (`/tenants/{id}/sessions`, `SECURITY_ADMIN`): search, and revoke by principal or for the whole tenant, reusing the tenant-suspension revocation workflow.
- Hardening (done): request body limit (413), trusted-proxy client IPs (`TRUSTED_PROXIES`), admin client allowlist (`ADMIN_CLIENT_IDS`), human-only administrators, database outage → 503, checksummed migration history (`app.ops.migrate`).
- OAuth/OIDC and JOSE library review against ADR-024/025/032 (gate).

Acceptance criteria:

- Every operation enforces the role matrix. Self-assignment is rejected.
- All mutations are audited atomically; an audit failure rolls back the change.
- Cross-tenant isolation is tested.

## Sprint 2 — Entra ID federation and SSO session

Deliverables:

- Platform multi-tenant Entra application with certificate credential in Azure Key Vault (ADR-018, ADR-039).
- Home-realm discovery (ADR-021).
- Authorization initiation: PKCE S256, state, nonce, `resource`, `prompt`, `max_age`.
- Upstream Entra request with PKCE, the transaction cookie and the callback.
- ID-token validation: issuer, `tid`, `oid`, `acct`, nonce, time.
- Principal mapping by (issuer, `oid`); membership modes `PREPROVISIONED` / `JIT_APP_ROLE`; guest policy.
- Assurance mapping and step-up (ADR-022).
- SSO session creation, cookie rotation and reuse rules (ADR-016).
- Admin token session check: the admin authorizer verifies the token's `sid` against an active SSO session, so signing out ends admin access immediately rather than at token expiry.
- Azure Key Vault client (official Azure SDK; AKS Workload Identity, `az login` against a dev Key Vault locally) and secret resolution for customer-app IdPs (ADR-036, ADR-039): at most a 5-minute cache, and one re-read on Entra `invalid_client`.
- Credential health-check job (daily, per `CUSTOMER_APP` IdP): reads the secret's expiry from Key Vault, test-authenticates to Entra with client credentials, records the observed status, and alerts at 30/14/7/1 days and on any failure.
- Rate limiting (Redis) on public protocol endpoints (`/authorize`, callback, `/token`, `/introspect`) and on the admin API, per client and per source IP.
- **Verification gate:** Entra claim behaviour confirmed and recorded in SDD §5.2.

Acceptance criteria:

- Successful federated login; SSO reuse works for a second application without upstream re-authentication.
- Rejection of invalid issuer, `tid`, audience and nonce; wrong tenant; unknown user in `PREPROVISIONED` mode.
- No lookup by email, UPN or `sub`.
- `UNKNOWN` assurance never satisfies an MFA policy.

## Sprint 3 — Token service and logout

Deliverables:

- Authorization code storage and redemption (60 s, single use, family revocation on replay).
- Client authentication: `private_key_jwt` (issuer audience rule, `jti` cache), mTLS, `client_secret_basic`.
- ID-token and RFC 9068 access-token issuance signed by the Azure Key Vault HSM key (RS256); JWKS with rotation overlap; Key Vault sign throughput checked against peak token rate (ADR-039).
- Discovery and RFC 8414 metadata; `iss` authorization-response parameter.
- Refresh-token rotation, replay detection and down-scoping.
- `client_credentials` for tenant-bound `SERVICE` clients.
- UserInfo, revocation (RFC 7009) and introspection (RFC 7662).
- RP-Initiated Logout and Back-Channel Logout with durable delivery.

Acceptance criteria:

- Valid Central IAM tokens are issued, and signatures are verified independently against JWKS.
- Code replay is rejected and its family revoked; concurrent refresh lets exactly one rotation succeed.
- Logout ends the SSO session, all application sessions and families; back-channel delivery retries; no open redirect.
- Metadata matches implemented capabilities exactly.

## Sprint 4 — API authorization and integration

Deliverables:

- Shared Python JWT validation library: RS256, `at+jwt`, single `aud`, `tenant_id`, scopes, `acr` step-up error (RFC 9470), JWKS caching with unknown-`kid` refresh.
- Protected sample API with tenant object authorization and an introspection path for a high-risk operation.
- Sample BFF demonstrating SSO, refresh, back-channel logout and `sub`-based user keying.
- Administrative revocation workflows (membership, access, assignment, tenant suspension).
- Integration documentation (BRD §16).
- OIDC conformance self-test run (OpenID Foundation conformance suite, Basic OP profile).

Acceptance criteria:

- Valid request succeeds. Invalid, cross-tenant, wrong-audience and ID-token-as-access-token requests fail.
- APIs validate locally using trusted JWKS.
- Revocation reaches introspection immediately and local validation within the access-token lifetime.

## Sprint 5 — Production hardening

Deliverables:

- Security testing.
- Penetration testing.
- Load testing.
- HA validation.
- Backup and recovery.
- Kubernetes production deployment.
- Monitoring and alerting.
- Runbooks.

Acceptance criteria:

- All release-blocking security tests pass.
- Operational recovery is demonstrated.
- Performance targets are met.
- Production approval is recorded.

---

# 21. CI/CD Architecture

Recommended pipeline:

```mermaid
flowchart TD
    COMMIT[Code Commit]
    LINT[Lint and Formatting]
    UNIT[Unit Tests]
    SAST[Static Analysis]
    DEP[Dependency and Secret Scan]
    INT[Integration Tests]
    SEC[Security Tests]
    BUILD[Build Container]
    SCAN[Container Scan and SBOM]
    SIGN[Image Signing]
    DEV[Deploy Development]
    QA[Integration and Acceptance Tests]
    STAGE[Staging Validation]
    APPROVE[Production Approval]
    PROD[Production Deployment]

    COMMIT --> LINT
    LINT --> UNIT
    UNIT --> SAST
    SAST --> DEP
    DEP --> INT
    INT --> SEC
    SEC --> BUILD
    BUILD --> SCAN
    SCAN --> SIGN
    SIGN --> DEV
    DEV --> QA
    QA --> STAGE
    STAGE --> APPROVE
    APPROVE --> PROD
```

Promotion must use the same immutable image artifact across environments.

Database migrations must be reviewed, backward-compatible where possible and executed through a controlled deployment process.

Do not allow application startup to perform unrestricted schema migrations in production.

---

# 22. Production Readiness Checklist

## Architecture

- [ ] Architecture decisions documented.
- [ ] Domain boundaries implemented.
- [ ] API contracts reviewed.
- [ ] Threat model completed.
- [ ] Tenant trust model approved.

## Database

- [ ] Existing migrations reconciled.
- [ ] Runtime role tested.
- [ ] RLS tests passed.
- [ ] Foreign-key tenant consistency passed.
- [ ] Audit attribution passed.
- [ ] Audit immutability passed.
- [ ] Connection-pool tenant isolation passed.
- [ ] Backup and restore tested.

## Authentication

- [ ] OIDC flow validated.
- [ ] PKCE S256 enforced.
- [ ] State and nonce tested.
- [ ] Exact redirect URI validation passed.
- [ ] Entra ID issuer and audience validation passed.
- [ ] Identity mapping verified.
- [ ] MFA assurance mapping approved.

## Tokens

- [ ] Access-token profile documented.
- [ ] JWT audience validation passed.
- [ ] Signing key custody verified.
- [ ] JWKS rotation tested.
- [ ] Authorization-code replay rejected.
- [ ] Refresh-token rotation passed.
- [ ] Refresh-token replay tested.
- [ ] Session revocation behavior documented.

## API security

- [ ] Cross-tenant tests passed.
- [ ] Object-level authorization passed.
- [ ] Rate limits configured.
- [ ] CORS and CSRF reviewed.
- [ ] Error responses do not leak secrets.
- [ ] Security scanning passed.

## Operations

- [ ] HA validated.
- [ ] PostgreSQL recovery tested.
- [ ] Vault failure behavior tested.
- [ ] Entra outage behavior tested.
- [ ] Monitoring and alerting enabled.
- [ ] Incident runbooks approved.
- [ ] Deployment rollback tested.

A production release requires recorded evidence for each applicable item, not merely a completed checklist.

---

# 23. Architecture Decisions Register

The previous register in this section used numbering that conflicted with the System Design register. It is retired. The single canonical register (ADR-001 to ADR-034) is `docs/05-Central-IAM-ADR-Design-Gap-Resolutions-v1.0.md` (ADR-034).

---

# 24. Standards and References

Implementation should be checked against the applicable specifications, including:

- RFC 6749 — OAuth 2.0 Authorization Framework.
- RFC 7636 — Proof Key for Code Exchange.
- RFC 8414 — OAuth 2.0 Authorization Server Metadata.
- RFC 7009 — OAuth 2.0 Token Revocation.
- RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens.
- RFC 8707 — Resource Indicators for OAuth 2.0.
- RFC 9207 — OAuth 2.0 Authorization Server Issuer Identification.
- RFC 7523 — JWT Profile for OAuth 2.0 Client Authentication.
- RFC 8705 — OAuth 2.0 Mutual-TLS Client Authentication.
- RFC 8252 — OAuth 2.0 for Native Apps.
- RFC 7662 — OAuth 2.0 Token Introspection.
- RFC 9470 — OAuth 2.0 Step Up Authentication Challenge.
- OpenID Connect RP-Initiated Logout 1.0 and Back-Channel Logout 1.0.
- RFC 8725 — JSON Web Token Best Current Practices.
- RFC 9700 — Best Current Practice for OAuth 2.0 Security.
- OpenID Connect Core 1.0.
- OpenID Connect Discovery 1.0.
- Microsoft identity platform documentation.
- OWASP Application Security Verification Standard.
- OWASP API Security Top 10.

Use the current applicable specification versions and security guidance during implementation.

---

# 25. Final Architecture Approval Statement

This document establishes the implementation architecture for Central Enterprise IAM (Blueprint v1.2).

The architecture is suitable as the development baseline for a centralized, multi-tenant enterprise identity platform.

It does not certify that the current database schema, application code, deployment infrastructure or security controls are production-ready. The nine-migration execution and reported catalog counts are user-reported; the actual SQL migration files and PostgreSQL catalog evidence must be reviewed before database implementation is frozen.

Production approval requires successful implementation, independent security review, database validation, integration testing, penetration testing, performance testing and operational recovery validation.

**Recommended next implementation milestone:** finish Sprint 0. The DDL baseline is done and verified. What remains is the FastAPI foundation on the uv project, connecting as the runtime role with tenant-context sessions, and the local quality-gate command that will later become the CI pipeline.
