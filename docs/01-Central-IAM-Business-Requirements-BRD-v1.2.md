# Central Enterprise IAM — Business Requirements Document

## Business and Functional Requirements (BRD / FRD)

| Metadata | Value |
|---|---|
| Document ID | CEIAM-BRD |
| Version | 1.2 |
| Date | 28 November 2026 |
| Status | Aligned requirements baseline (SDD v3.0, DDD v3.0, ADR register v1.0) |
| Product | Central Enterprise Identity and Access Management (Central IAM) |
| Initial identity provider | Microsoft Entra ID |
| Deployment model | Self-hosted Kubernetes |
| Preferred stack | Python 3.12, FastAPI, PostgreSQL 15, Redis, Azure Key Vault (HSM) on AKS (ADR-039) |
| Supersedes | BRD v1.0 (`README.md` / `README(1).md`) |

------------------------------------------------------------------------

## Document control

Revision 1.2 applies the design-gap decisions in `docs/05-Central-IAM-ADR-Design-Gap-Resolutions-v1.0.md`:
- central SSO and logout model;
- membership provisioning;
- Entra identity key;
- home-realm discovery;
- platform-registered API resources;
- client types;
- tenant-bound service clients;
- per-application assignment;
- resolution of the open decisions in §21.

Revision 1.1 resolved the MVP authorization scope. Full tenant RBAC is deferred. MVP authorization uses tenant membership, explicit tenant application access, optional per-application assignment, API resource grants and scope grants. Platform administration remains separate.

## 1. Purpose

This document defines the business, functional, security, operational,
scalability and production-readiness requirements for a Central
Enterprise Identity and Access Management platform.

Central IAM will provide a common authentication, federation, token
issuance and basic authorization service for multiple enterprise tenants
and applications. Users authenticate through an approved enterprise
Identity Provider (IdP), initially Microsoft Entra ID. Central IAM
validates the upstream authentication, applies tenant and application
access policy, and issues Central IAM tokens for registered applications
and APIs.

The platform is intended for enterprise production use and must be
designed for high availability, strong tenant isolation, auditable
operations, controlled change, resilience and horizontal scale.

### 1.1 Product vision

Provide one trusted identity and access layer through which enterprise
applications can authenticate users and obtain consistent,
policy-controlled access tokens without each application implementing
its own federation and token lifecycle.

### 1.2 Core principles

1.  **Security by design:** Security controls are mandatory acceptance
    criteria, not optional enhancements.
2.  **Zero-trust access:** Every request is authenticated and authorized
    for its intended audience, tenant, operation and resource.
3.  **Least privilege:** Users, applications, administrators and service
    identities receive only the permissions required.
4.  **Tenant isolation:** No tenant may access another tenant's
    identity, configuration, session, token or audit data.
5.  **Standards-based interoperability:** Use OAuth 2.0 and OpenID
    Connect (OIDC) correctly, with maintained protocol and cryptographic
    libraries.
6.  **No custom cryptography:** Do not implement cryptographic
    primitives, JWT signing, JOSE parsing, TLS or protocol parsing from
    scratch.
7.  **Resilience:** A single pod, node or availability-zone failure must
    not cause an avoidable platform outage.
8.  **Privacy by default:** Store only identity and authentication
    metadata required for federation, authorization, audit and
    operations.
9.  **Observable and auditable:** Security-relevant activity must be
    traceable without logging credentials, tokens or secrets.
10. **Secure failure behavior:** When a required security decision
    cannot be made, the system must fail closed for protected
    operations.

> **Meaning of zero tolerance:** The platform must have zero tolerance
> for known critical security defects, unauthorized cross-tenant access,
> acceptance of invalid tokens, exposure of secrets, unapproved
> privilege escalation and bypass of mandatory security policy. Absolute
> zero risk cannot be guaranteed; residual risks must be documented,
> owned, mitigated and formally accepted by authorized stakeholders.

------------------------------------------------------------------------

## 2. Scope

### 2.1 In scope

- Multi-tenant identity federation.
- Microsoft Entra ID integration as the initial upstream IdP.
- OIDC Authorization Code flow with PKCE S256 for supported interactive clients.
- Central IAM authorization server, OIDC Provider behavior and token issuance.
- Central IAM access-token validation and JWKS publication.
- Central IAM ID-token issuance to OIDC clients when the `openid` scope is requested.
- Minimal global principal identity mapping and tenant membership.
- Global application registration and explicit per-tenant application access.
- MVP authorization using active tenant membership, tenant application access, API resources and approved OAuth scope grants.
- Central SSO session management, logout and revocation.
- Refresh-token lifecycle, rotation, reuse detection and revocation.
- MFA/authentication-assurance evaluation using trusted upstream IdP evidence.
- Application/client registration and onboarding.
- Service-to-service authentication using OAuth Client Credentials for registered confidential service clients, subject to the service-principal and tenant-grant data model being verified.
- Security audit events and administrative audit trails.
- Operational health, metrics, logs, tracing and alerting.
- High availability, backup, recovery, scaling and production operations.
- Security testing, protocol conformance and release governance.

**MVP authorization boundary:** full tenant RBAC is deferred. Do not require `roles`, `role_scopes` or `membership_roles` tables for the initial release. Fixed platform-administration roles are separately controlled through `platform_admin_assignments` and centrally enforced in the service layer.

### 2.2 Explicitly out of scope for the initial release

- Full tenant RBAC, role hierarchy and tenant-delegated administration.
- General-purpose permission catalog and policy authoring language.
- Local username/password authentication and custom password storage.
- Custom MFA enrollment or verification engine.
- Custom authenticator, OTP, passkey or biometric implementation.
- SCIM provisioning and deprovisioning.
- Enterprise directory replacement.
- Advanced ABAC or relationship-based authorization.
- Centralized business-resource authorization decisions for every application object.
- Social login and consumer identity providers.
- Multiple upstream IdPs beyond the initial Entra integration, although the design must support future provider adapters.
- Local break-glass administrator authentication in the default MVP; any required emergency path needs a separate security design.
- A distributed microservice architecture at initial launch.
- Public browser SPA clients (SPAs integrate through a BFF).
- `offline_access`, end-user consent screens and dynamic client registration.
- Front-channel logout (RP-initiated and back-channel logout are in scope).
- DPoP, PAR and JAR (see ADR-033 for compensating controls).
- Cross-tenant principal linking and sharing one Entra directory across Central IAM tenants.

### 2.3 Minimal identity records are required

Although full user management is excluded, Central IAM must maintain a
minimal internal principal identifier and external identity mapping.
This is required for stable token subjects, tenant membership, service identity mapping where applicable, session correlation, audit and authorization.

The initial release must not become a profile-management system.

------------------------------------------------------------------------

## 3. Stakeholders and user classes

  -----------------------------------------------------------------------
  Stakeholder / actor                 Responsibilities
  ----------------------------------- -----------------------------------
  Enterprise tenant administrator     MVP: grants Entra admin consent,
  (customer Entra administrator)      configures Conditional Access, user
                                      and app-role assignment in the
                                      customer directory. Delegated
                                      Central IAM tenant administration
                                      is deferred.

  Central IAM platform administrator  Operate the platform; perform all
                                      tenant, application, grant and
                                      membership configuration in MVP

  Application owner                   Provide registration details and
                                      remain accountable owner; platform
                                      administrators perform the
                                      registration in MVP

  Security administrator              Review assurance policies, audit
                                      events and security posture

  End user                            Authenticate through the enterprise
                                      IdP and access approved
                                      applications

  Application / API                   Initiate authentication, validate
                                      Central IAM tokens and enforce
                                      resource authorization

  Service identity                    Authenticate machine-to-machine and
                                      access approved APIs

  Security operations team            Monitor alerts, investigate
                                      incidents and manage response

  Platform operations team            Deploy, scale, back up and recover
                                      the service
  -----------------------------------------------------------------------

Privileged administrative access must be separated from ordinary user
access. Administrative actions must be authenticated strongly,
authorized explicitly, audited and attributable to an individual or
approved automation identity.

------------------------------------------------------------------------

## 4. Business objectives and outcomes

  -----------------------------------------------------------------------
  ID                      Business objective      Expected outcome
  ----------------------- ----------------------- -----------------------
  BO-01                   Centralize              Applications use one
                          authentication          trusted IAM service

  BO-02                   Enable enterprise SSO   Users can access
                                                  multiple registered
                                                  applications without
                                                  repeated sign-in when
                                                  policy permits

  BO-03                   Support multiple        Tenants maintain
                          organizations           isolated IdP and access
                                                  configuration

  BO-04                   Standardize token       APIs trust Central IAM
                          issuance                tokens rather than
                                                  handling upstream IdP
                                                  tokens

  BO-05                   Centralize basic        Membership, tenant app
                          authorization           access, resource grants
                                                  and scopes are enforced

  BO-06                   Delegate MFA            Existing enterprise IdP
                                                  policy performs MFA;
                                                  Central IAM evaluates
                                                  assurance evidence

  BO-07                   Improve security        Authentication,
                          visibility              authorization and
                                                  administrative actions
                                                  are auditable

  BO-08                   Scale for enterprise    Horizontal scaling
                          adoption                supports agreed peak
                                                  load and availability
                                                  objectives

  BO-09                   Reduce application      Applications follow a
                          integration effort      repeatable OIDC
                                                  integration and
                                                  onboarding process

  BO-10                   Preserve future         Additional IdPs,
                          extensibility           stronger assurance and
                                                  advanced authorization
                                                  can be added without
                                                  redesigning core
                                                  identity boundaries
  -----------------------------------------------------------------------

------------------------------------------------------------------------

## 5. High-level solution overview

### 5.1 Trust model

1.  The enterprise IdP authenticates the human user.
2.  Central IAM validates the upstream OIDC response and the configured
    tenant relationship.
3.  Central IAM resolves the external identity to a stable internal
    principal.
4.  Central IAM evaluates tenant membership, application registration,
    membership, application access, resource/scope grants and authentication assurance.
5.  Central IAM issues its own access token for a specific API audience.
6.  The application or API validates the Central IAM token and enforces
    resource-level authorization.

Upstream Entra access tokens must not be used as the default bearer
token for internal APIs. Central IAM tokens must have their own issuer,
audience, signing keys and validation policy.

### 5.2 Logical components

-   Federation and IdP adapter.
-   OIDC authorization server.
-   Tenant registry and tenant policy service.
-   Application/client registry.
-   Principal and external identity mapping.
-   Membership and authorization service.
-   Scope and audience registry.
-   Authentication assurance manager.
-   Session and refresh-token manager.
-   Signing-key and JWKS manager.
-   Audit and security-event service.
-   Administrative API.
-   Operational health and telemetry endpoints.

### 5.3 Architectural approach

The first production release should use a modular monolith with explicit
module boundaries. The application should be horizontally scalable and
stateless at the web/API process layer. Durable state must be stored in
PostgreSQL or another explicitly approved durable system. Redis may be
used for ephemeral state and cache, but must not be the sole source of
truth for durable identity, authorization or revocation records.

------------------------------------------------------------------------

## 6. Business requirements

  -----------------------------------------------------------------------
  ID                      Requirement             Priority
  ----------------------- ----------------------- -----------------------
  BR-001                  The platform shall      Must
                          provide a single        
                          central authentication  
                          and token service for   
                          registered enterprise   
                          applications.           

  BR-002                  The platform shall      Must
                          support multiple        
                          isolated enterprise     
                          tenants.                

  BR-003                  Each tenant shall be    Must
                          associated with one or  
                          more explicitly         
                          approved                
                          identity-provider       
                          configurations; initial 
                          release supports        
                          Microsoft Entra ID.     

  BR-004                  Tenant onboarding and   Must
                          identity-provider       
                          configuration shall     
                          require authorized      
                          administrative          
                          approval.               

  BR-005                  Applications shall be   Must
                          registered before they  
                          can use Central IAM.    

  BR-006                  Users shall             Must
                          authenticate through    
                          their tenant's          
                          configured IdP; Central 
                          IAM shall not maintain  
                          local user passwords.   

  BR-007                  Central IAM shall issue Must
                          its own tokens for      
                          registered              
                          application/API         
                          audiences.              

  BR-008                  Applications shall be   Must
                          able to implement SSO   
                          through standard OIDC   
                          behavior.               

  BR-009                  Central IAM shall       Must
                          enforce membership,
                          tenant application access,
                          API resource grants and
                          OAuth scopes. Full tenant
                          RBAC is deferred.

  BR-010                  The platform shall      Must
                          evaluate                
                          MFA/authentication      
                          assurance based on      
                          trusted IdP evidence    
                          and configured tenant   
                          policy.                 

  BR-011                  The platform shall      Must
                          support session         
                          termination and         
                          refresh-token           
                          revocation.             

  BR-012                  Security-relevant and   Must
                          privileged              
                          administrative          
                          activities shall be     
                          auditable.              

  BR-013                  The platform shall      Must
                          support horizontal      
                          scaling and high        
                          availability.           

  BR-014                  The platform shall      Must
                          provide secure          
                          operational interfaces  
                          for health, metrics and 
                          diagnostics.            

  BR-015                  The platform shall      Should
                          support future IdP      
                          adapters without        
                          changing the core token 
                          and principal model.    

  BR-016                  The platform shall      Must
                          support                 
                          machine-to-machine      
                          authentication for      
                          approved service        
                          clients.                

  BR-017                  The platform shall      Must
                          provide controlled key  
                          rotation and emergency  
                          key revocation          
                          procedures.             

  BR-018                  The platform shall      Should
                          support tenant-specific 
                          session and assurance   
                          policies within         
                          platform security       
                          limits.                 
  -----------------------------------------------------------------------

------------------------------------------------------------------------

## 7. Functional requirements

### 7.1 Tenant management

  --------------------------------------------------------------------------
  ID                      Requirement             Acceptance criteria
  ----------------------- ----------------------- --------------------------
  FR-TEN-001              Create a tenant with a  Duplicate tenant
                          unique immutable        identifiers are rejected.
                          identifier.             

  FR-TEN-002              Maintain tenant name,   Changes are authorized and
                          status, approved        audited.
                          domains where           
                          applicable,             
                          configuration and       
                          lifecycle metadata.     

  FR-TEN-003              Support tenant states:  Suspended, retiring and
                          PROVISIONING, ACTIVE,   retired tenants cannot
                          SUSPENDED, RETIRING     initiate new authorization
                          and RETIRED.            or token issuance;
                                                  suspension revokes
                                                  sessions.

  FR-TEN-004              Associate IdP           A provider cannot be used
                          configuration with a    by an unrelated tenant.
                          tenant.                 

  FR-TEN-005              Resolve tenant context  Hints (SSO session,
                          through home-realm      tenant_hint, verified
                          discovery and prove it  login_hint domain, org
                          with the validated      picker) only route;
                          upstream issuer and     caller-supplied tenant IDs
                          tid (ADR-021).          never establish tenant
                                                  authority.

  FR-TEN-006              Enforce tenant          Automated cross-tenant
                          isolation for all       negative tests pass.
                          tenant-owned reads and  
                          writes.                 

  FR-TEN-007              Record all tenant       Audit record identifies
                          configuration changes.  actor, target, time and
                                                  change outcome.
  --------------------------------------------------------------------------

### 7.2 Identity-provider federation

  -----------------------------------------------------------------------
  ID                      Requirement             Acceptance criteria
  ----------------------- ----------------------- -----------------------
  FR-IDP-001              Integrate with          Successful test tenant
                          Microsoft Entra ID      login completes end to
                          using OIDC.             end.

  FR-IDP-002              Configure               No arbitrary issuer or
                          tenant-specific         metadata URL is
                          authority, issuer,      accepted from an
                          client credentials and  end-user request.
                          allowed claims.         

  FR-IDP-003              Validate authorization  Missing, mismatched or
                          response state and      replayed values are
                          nonce.                  rejected.

  FR-IDP-004              Validate ID-token       Invalid signature or
                          signature using trusted unknown signing key is
                          provider metadata/JWKS. rejected safely.

  FR-IDP-005              Validate issuer,        Wrong issuer, audience,
                          audience, expiry,       tenant or expired
                          not-before, tenant      tokens are rejected.
                          context and required    
                          protocol claims.        

  FR-IDP-006              Use exact registered    Wildcard or
                          redirect URI matching.  unregistered callback
                                                  URLs are rejected.

  FR-IDP-007              Use Authorization Code  Code verifier is
                          flow with PKCE S256 for required and validated.
                          interactive clients.    

  FR-IDP-008              Cache provider metadata Key rollover is
                          and JWKS securely with  supported without
                          bounded refresh         disabling signature
                          behavior.               validation.

  FR-IDP-009              Restrict outbound       SSRF and arbitrary
                          federation traffic to   metadata retrieval
                          approved destinations.  tests pass.

  FR-IDP-010              Support provider        Disabled providers
                          configuration           cannot initiate new
                          disablement and         authentication.
                          credential rotation.    
  -----------------------------------------------------------------------

### 7.3 Principal mapping and membership

  -----------------------------------------------------------------------
  ID                      Requirement             Acceptance criteria
  ----------------------- ----------------------- -----------------------
  FR-PRI-001              Create or resolve a     Same external identity
                          stable internal         maps consistently to
                          principal identifier    the same principal
                          after successful        within the defined
                          trusted authentication. identity namespace.

  FR-PRI-002              Store an external       Entra key is the
                          identity mapping based  tenant-specific issuer
                          on validated issuer and plus oid; sub, email and
                          immutable provider      display name are never
                          subject identifiers.    lookup keys.

  FR-PRI-003              Support tenant-scoped   Suspended or inactive
                          membership status.      membership prevents
                                                  authorization.

  FR-PRI-004              Support membership      Default PREPROVISIONED
                          modes per tenant:       (admin creates by Entra
                          PREPROVISIONED or       oid); JIT_APP_ROLE
                          JIT_APP_ROLE (ADR-020). creates membership only
                                                  when the required Entra
                                                  app role is present and
                                                  re-checks it each login.

  FR-PRI-005              Prevent unintended      No cross-tenant or
                          identity linking across cross-provider linking
                          tenants or providers.   in MVP; one Entra
                                                  directory maps to one
                                                  tenant.

  FR-PRI-008              Support B2B guest       Guests are denied unless
                          users per tenant        tenant policy allows
                          policy.                 them; missing guest
                                                  evidence is treated as
                                                  guest.

  FR-PRI-006              Record identity mapping Changes are auditable
                          and membership changes. and attributable.

  FR-PRI-007              Avoid storing           Data inventory and
                          unnecessary user        privacy review approve
                          profile data.           stored attributes.
  -----------------------------------------------------------------------

### 7.4 Application/client registration

  -----------------------------------------------------------------------
  ID                      Requirement             Acceptance criteria
  ----------------------- ----------------------- -----------------------
  FR-APP-001              Register each           Unregistered clients
                          application with unique cannot use
                          client ID and owner.    authorization
                                                  endpoints.

  FR-APP-002              Record application      Invalid or unsafe
                          type, allowed grants,   combinations are
                          redirect URIs,          rejected. Audiences and
                          post-logout URIs,       scopes come from the
                          back-channel logout     platform API catalog and
                          URI and owner.          tenant grants.

  FR-APP-003              Support WEB             Client authentication
                          (confidential BFF),     follows ADR-025; public
                          NATIVE (public) and     SPA clients are
                          SERVICE application     rejected.
                          types.                  

  FR-APP-004              Support confidential    Secrets or private keys
                          client authentication   are never exposed to
                          using approved methods. browser clients.

  FR-APP-005              Allow application       Suspended clients
                          enablement, suspension  cannot obtain new
                          and retirement.         tokens.

  FR-APP-006              Require administrative  Redirect URI, audience
                          approval for sensitive  and grant changes are
                          registration changes.   audited and, where
                                                  configured, require
                                                  dual approval.

  FR-APP-007              Prevent broad wildcard  Exact URI allowlisting
                          redirect URI            is enforced.
                          registration.           

  FR-APP-008              Support                 A token issued for one
                          application-specific    API is rejected by
                          token audiences and     another API.
                          scopes.                 
  -----------------------------------------------------------------------

### 7.5 Authorization and access control

| ID | Requirement | Acceptance criteria |
|---|---|---|
| FR-AUTHZ-001 | Enforce active tenant, active global application, active tenant application access and active principal/membership, at authorization, SSO reuse and refresh. | Any inactive, expired or revoked relationship causes authorization denial. |
| FR-AUTHZ-002 | Support platform-registered API resources and resource-specific OAuth scopes, enabled per tenant through grants; clients name the API with the RFC 8707 `resource` parameter. | A token has exactly one audience and contains only requested scopes that are active and explicitly granted for the client, tenant and audience. |
| FR-AUTHZ-008 | Support optional per-application user assignment for a tenant application. | When assignment is required, unassigned members are denied at authorization, SSO reuse and refresh. |
| FR-AUTHZ-003 | Enforce application-to-resource and application-to-scope grants. | A grant for one tenant/resource cannot authorize another tenant/resource. |
| FR-AUTHZ-004 | Enforce least privilege and deny by default. | Missing, inactive, expired or ambiguous authorization data causes denial. |
| FR-AUTHZ-005 | Require resource APIs to perform object-level authorization. | A valid token and scope do not grant access to every object. |
| FR-AUTHZ-006 | Prevent client-controlled tenant, role or scope escalation. | Browser-supplied tenant identifiers or authorization claims cannot override trusted server-side grants. |
| FR-AUTHZ-007 | Record security-relevant authorization decisions. | Decision events are attributable and contain no credentials or raw tokens. |

**MVP boundary:** tenant RBAC and role-to-scope mapping are deferred. The initial release uses membership, tenant application access, API resource grants and scope grants. Future RBAC must compose with these controls rather than replace them.

### 7.6 Authorization server and token service

  -----------------------------------------------------------------------
  ID                      Requirement             Acceptance criteria
  ----------------------- ----------------------- -----------------------
  FR-TOK-001              Implement OIDC          Metadata accurately
                          discovery metadata.     advertises supported
                                                  endpoints and
                                                  capabilities.

  FR-TOK-002              Implement authorization Only supported and
                          endpoint.               registered flows are
                                                  accepted.

  FR-TOK-003              Implement token         Codes are single-use,
                          endpoint for            short-lived and bound
                          authorization-code      to client and PKCE
                          exchange.               verifier.

  FR-TOK-004              Issue Central IAM       Resource servers reject
                          access tokens with      tokens with incorrect
                          explicit issuer and     issuer or audience.
                          audience.               

  FR-TOK-005              Publish public signing  Keys include key
                          keys through JWKS.      identifiers and are
                                                  rotated safely.

  FR-TOK-006              Use a standards-aligned Token header, type,
                          JWT access-token        claims and validation
                          profile.                rules are documented
                                                  and tested.

  FR-TOK-007              Issue opaque refresh    Raw refresh tokens are
                          tokens with sufficient  not stored in the
                          cryptographic entropy.  database.

  FR-TOK-008              Rotate refresh tokens   Reuse of an invalidated
                          on use.                 token is detected and
                                                  triggers configured
                                                  family/session
                                                  response.

  FR-TOK-009              Support refresh-token   Revoked token cannot be
                          revocation.             used to obtain new
                                                  access tokens.

  FR-TOK-010              Support access-token    TTL is bounded by
                          TTL policy and          platform policy and
                          audience-specific       cannot be extended by
                          claims.                 the client.

  FR-TOK-011              Reject unsupported      Implicit and
                          grant types.            resource-owner password
                                                  grants are disabled.

  FR-TOK-012              Separate ID-token and   ID tokens are never
                          access-token            accepted as API bearer
                          validation.             access tokens.

  FR-TOK-013              Provide RFC 7662        Introspection is
                          introspection for       authenticated, limited
                          registered resource     to the resource's own
                          servers of high-risk    audience, reflects
                          APIs only.              session revocation and
                                                  is rate-limited.
  -----------------------------------------------------------------------

**FR-TOK-014 — OIDC ID-token issuance:** When an authorization request includes the `openid` scope and the OIDC Authorization Code flow succeeds, Central IAM shall issue an ID token to the registered OIDC client. The ID token must use the canonical issuer, the client ID as audience, the stable internal principal as subject, and the validated nonce/authentication context required by the selected OIDC profile. Resource APIs must reject ID tokens as access tokens.

### 7.7 Session and logout management

  -----------------------------------------------------------------------
  ID                      Requirement             Acceptance criteria
  ----------------------- ----------------------- -----------------------
  FR-SES-001              Maintain server-side    Session lifecycle is
                          Central IAM SSO         independent of
                          sessions and per-       individual pod memory;
                          application sessions    an application session
                          (ADR-016).              never outlives its SSO
                                                  session.

  FR-SES-002              Enforce idle and        Expired sessions cannot
                          absolute session        be silently renewed
                          timeouts.               outside policy.

  FR-SES-003              Bind session to tenant, Session cannot be
                          principal and relevant  reused across unrelated
                          client context.         tenant or client
                                                  boundaries.

  FR-SES-004              Rotate session          Session fixation tests
                          identifiers after       pass.
                          authentication and      
                          privilege changes.      

  FR-SES-005              Support OIDC            SSO session,
                          RP-Initiated Logout and application sessions
                          Back-Channel Logout.    and refresh families
                                                  are invalidated;
                                                  registered BFFs receive
                                                  a back-channel logout
                                                  token; post-logout
                                                  redirects are exact
                                                  matches only.

  FR-SES-006              Clear browser session   Cookies use Secure,
                          cookies using secure    HttpOnly and an
                          attributes.             appropriate SameSite
                                                  policy.

  FR-SES-007              Define upstream IdP     Local logout is not
                          logout behavior.        misrepresented as
                                                  guaranteed global IdP
                                                  logout.

  FR-SES-008              Define behavior for     Residual validity
                          already issued JWTs     window and any online
                          after logout.           revocation controls are
                                                  documented.
  -----------------------------------------------------------------------

### 7.8 MFA and authentication assurance

  -----------------------------------------------------------------------
  ID                      Requirement             Acceptance criteria
  ----------------------- ----------------------- -----------------------
  FR-MFA-001              Delegate MFA challenge  Central IAM does not
                          and verification to the store or verify OTP
                          configured IdP in the   secrets.
                          initial release.        

  FR-MFA-002              Normalize assurance     Missing or untrusted
                          evidence into           evidence is never
                          `satisfied`,            treated as satisfied.
                          `not_satisfied` or      
                          `unknown`.              

  FR-MFA-003              Evaluate                Entra-specific mappings
                          provider-specific       are documented and
                          claims and configured   tested against
                          authentication context. supported flows.

  FR-MFA-004              Support tenant          Authorization is denied
                          minimum-assurance       or step-up requested
                          policy.                 when policy is not met.

  FR-MFA-005              Support authentication  Stale authentication
                          freshness requirements  cannot satisfy a
                          for sensitive           stricter freshness
                          operations.             policy.

  FR-MFA-006              Record assurance result Raw tokens and
                          and relevant context in sensitive
                          authentication events.  authentication method
                                                  secrets are not logged.

  FR-MFA-007              Support future provider Provider-specific
                          adapters with           claims do not leak into
                          normalized assurance    the common
                          contracts.              authorization model.
  -----------------------------------------------------------------------

### 7.9 Machine-to-machine authentication

  -----------------------------------------------------------------------
  ID                      Requirement             Acceptance criteria
  ----------------------- ----------------------- -----------------------
  FR-M2M-001              Register service        Service identities are
                          clients independently   distinguishable from
                          of human principals.    users.

  FR-M2M-002              Support OAuth Client    Only registered service
                          Credentials for         clients can obtain
                          approved confidential   tokens.
                          clients.                

  FR-M2M-003              Prefer                  Client authentication
                          `private_key_jwt` or    method is enforced per
                          mTLS for confidential   registration.
                          service clients where   
                          feasible.               

  FR-M2M-004              Issue narrow audience-  Service tokens cannot
                          and scope-restricted    access unrelated APIs.
                          tokens.                 

  FR-M2M-005              Support service         Old credentials are
                          credential rotation and invalidated according
                          revocation.             to controlled rotation
                                                  policy.

  FR-M2M-006              Audit service-token     Service identity and
                          issuance and privileged client ID are
                          service actions.        attributable.
  -----------------------------------------------------------------------

**Service-client boundary (ADR-026):** Client Credentials is for registered confidential `SERVICE` clients only. Each one is bound to exactly one tenant and one dedicated service principal, and authenticates with `private_key_jwt` or mTLS. It does not represent a human login, does not issue an OIDC ID token, and never uses a human refresh-token/session flow. The binding is defined in DDD v3.0 §14 and must pass the DDD §12 tests before the capability is enabled in production.

### 7.10 Audit and security events

  -----------------------------------------------------------------------
  ID                      Requirement             Acceptance criteria
  ----------------------- ----------------------- -----------------------
  FR-AUD-001              Record successful and   Event includes
                          failed authentication   timestamp, tenant,
                          events.                 provider, outcome and
                                                  correlation ID.

  FR-AUD-002              Record token issuance,  Events do not contain
                          refresh, revocation and raw tokens or secrets.
                          relevant failures.      

  FR-AUD-003              Record administrative   Actor, target, action,
                          changes to tenants,     timestamp and result
                          providers, clients,     are captured.
                          application access, resource/scope grants and keys. 

  FR-AUD-004              Protect audit records   Access is restricted
                          against unauthorized    and tamper-evident
                          modification or         retention is
                          deletion.               implemented.

  FR-AUD-005              Support audit           Delivery failures are
                          export/integration with monitored and retried
                          enterprise SIEM.        without silent loss.

  FR-AUD-006              Apply documented        Retention is
                          retention and deletion  configurable within
                          policies.               approved legal/security
                                                  boundaries.

  FR-AUD-007              Use correlation IDs     Events can be
                          across IAM requests and correlated without
                          downstream              exposing credentials.
                          integrations.           
  -----------------------------------------------------------------------

### 7.11 Administration and governance

-   Administrative APIs must be separately protected from end-user APIs.
-   MVP administrative APIs are restricted to centrally assigned platform administrators.
-   Platform administrator roles are a small fixed set enforced in the service layer and represented by `platform_admin_assignments`; a general permission catalog is deferred.
-   Tenant-delegated administration is not part of MVP.
-   High-impact changes should support approval or dual control according to the approved operating policy.
-   Privileged access requires strong authentication and appropriate assurance.
-   Administrative actions must be audited.
-   Local break-glass access is excluded from default MVP and requires a separate approved security design.
-   Configuration changes must be validated before activation.
-   Production tenant, provider, client, redirect URI and signing-key
    changes must follow change-management controls.

------------------------------------------------------------------------

## 8. Non-functional requirements

Numeric targets below are proposed baseline targets. They must be
confirmed through workload modelling, business impact analysis and
production load testing before being treated as contractual SLAs.

  -----------------------------------------------------------------------
  ID                      Area                    Requirement / proposed
                                                  baseline
  ----------------------- ----------------------- -----------------------
  NFR-001                 Availability            Target 99.95% monthly
                                                  service availability,
                                                  subject to approved SLO
                                                  and dependency
                                                  assumptions.

  NFR-002                 Scalability             Horizontally scale
                                                  stateless IAM replicas;
                                                  demonstrate agreed peak
                                                  login and token
                                                  throughput with safety
                                                  margin.

  NFR-003                 Performance             Establish p95/p99
                                                  targets for
                                                  authorization, token
                                                  exchange, refresh and
                                                  administrative APIs
                                                  through benchmark
                                                  testing.

  NFR-004                 Resilience              No single application
                                                  pod failure should
                                                  cause service outage.

  NFR-005                 Database HA             PostgreSQL must have an
                                                  approved HA, backup and
                                                  recovery design.

  NFR-006                 Cache HA                Redis failure must not
                                                  corrupt durable
                                                  identity or
                                                  authorization state.

  NFR-007                 Recovery                Define and test
                                                  RPO/RTO; proposed
                                                  initial targets require
                                                  business approval.

  NFR-008                 Tenant isolation        No cross-tenant data
                                                  exposure under normal,
                                                  error, concurrency or
                                                  failure conditions.

  NFR-009                 Security                No unresolved critical
                                                  or high-severity
                                                  security findings at
                                                  production go-live
                                                  without formal
                                                  exception approval.

  NFR-010                 Observability           Metrics, structured
                                                  logs and distributed
                                                  traces for critical
                                                  journeys.

  NFR-011                 Maintainability         Modular boundaries,
                                                  code review, automated
                                                  tests, dependency
                                                  governance and
                                                  documented interfaces.

  NFR-012                 Compatibility           Published protocol and
                                                  API compatibility
                                                  policy.

  NFR-013                 Portability             Deployable to supported
                                                  self-hosted Kubernetes
                                                  environments using
                                                  versioned Helm
                                                  artifacts.

  NFR-014                 Privacy                 Data minimization,
                                                  retention, deletion and
                                                  access controls.

  NFR-015                 Accessibility           Administrative and
                                                  login experiences must
                                                  meet the organization's
                                                  accessibility standard.

  NFR-016                 Operability             Runbooks for
                                                  deployment, scaling,
                                                  key rotation,
                                                  incidents, backup and
                                                  restore.

  NFR-017                 Capacity                Capacity limits and
                                                  saturation alerts for
                                                  CPU, memory, DB pools,
                                                  Redis, queueing and
                                                  upstream IdP
                                                  dependencies.

  NFR-018                 Upgrade safety          Rolling upgrades,
                                                  backward-compatible
                                                  migrations and rollback
                                                  strategy.
  -----------------------------------------------------------------------

### 8.1 Performance test dimensions

Measure separately:

-   Concurrent interactive login attempts.
-   Authorization endpoint requests per second.
-   Callback and token-exchange throughput.
-   Refresh-token throughput.
-   JWKS retrieval and cache hit ratio.
-   Tenant/provider configuration lookup latency.
-   Session read/write throughput.
-   Database connection utilization and query latency.
-   Audit event throughput and delivery lag.
-   Failure recovery and load redistribution after pod/node loss.

Do not equate total registered users with concurrent load. Capacity
planning must use measured concurrency and transaction rates.

------------------------------------------------------------------------

## 9. Security requirements and control baseline

### 9.1 Protocol and federation security

-   Use OAuth 2.0 and OIDC standards correctly.
-   Use Authorization Code flow with PKCE S256 for interactive clients.
-   Require state and nonce validation.
-   Require exact redirect URI matching.
-   Reject implicit and resource-owner password grants.
-   Validate issuer, audience, signature, expiry, not-before and
    required claims.
-   Use trusted metadata and JWKS sources only.
-   Prevent SSRF through provider discovery and outbound federation.
-   Restrict accepted algorithms and token types.
-   Handle signing-key rollover safely.
-   Apply request correlation and replay protections.

### 9.2 Token and cryptographic security

-   Use vetted cryptographic libraries.
-   Use asymmetric signing keys protected by KMS/HSM/Vault-backed
    controls.
-   Never embed private signing keys in source code, container images or
    ordinary configuration.
-   Maintain key ownership, rotation, activation, retirement and
    emergency revocation procedures.
-   Use unique `kid` values and overlapping public-key publication
    during normal rotation.
-   Use cryptographically secure random values for state, nonce,
    authorization codes and refresh tokens.
-   Store refresh tokens only as secure hashes.
-   Prevent token leakage through URLs, logs, browser storage and
    telemetry.
-   Validate token issuer, audience, type, signature, time claims and
    permitted scopes in every resource server.
-   Define key compromise response and forced re-authentication
    procedures.

### 9.3 Browser and application security

-   Prefer a Backend-for-Frontend for browser applications so OAuth
    tokens remain server-side.
-   Use Secure, HttpOnly cookies and an appropriate SameSite setting.
-   Implement CSRF protections for cookie-authenticated state-changing
    requests.
-   Enforce strict CORS allowlists.
-   Apply Content Security Policy and security headers.
-   Avoid storing long-lived bearer tokens in local storage.
-   Protect callback routes and prevent open redirects.
-   Apply session fixation protections.
-   Use secure logout and session invalidation behavior.

### 9.4 API and authorization security

-   Validate access tokens locally using trusted JWKS.
-   Enforce exact issuer and audience.
-   Enforce expiry and not-before.
-   Enforce allowed algorithms and token type.
-   Check scopes and tenant context.
-   Perform object-level authorization in the resource API.
-   Never trust tenant IDs, roles or scopes supplied by the browser.
-   Deny by default.
-   Avoid broad wildcard permissions.
-   Separate human and service identities.
-   Apply rate limits and abuse controls to sensitive endpoints.

### 9.5 Tenant isolation

-   Include tenant ownership on all tenant-owned data.
-   Use composite foreign keys and tenant-aware uniqueness constraints.
-   Enforce tenant scope in every repository/service query.
-   Consider PostgreSQL Row-Level Security as defense in depth.
-   Prevent cross-tenant cache-key collisions.
-   Scope sessions, refresh tokens, tenant application grants, resource grants and audit queries to the correct tenant.
-   Ensure background jobs and administrative tools preserve tenant
    context.
-   Test cross-tenant access using negative and adversarial test cases.
-   Ensure support personnel cannot browse tenant data without
    authorized, audited access.

### 9.6 Infrastructure and supply-chain security

-   Run containers as non-root with read-only root filesystem where
    feasible.
-   Use minimal, approved base images.
-   Pin dependencies and scan them continuously.
-   Generate and retain software bills of materials (SBOMs).
-   Sign and verify build artifacts/images where supported.
-   Apply image vulnerability scanning and admission controls.
-   Use Kubernetes NetworkPolicies and least-privilege RBAC.
-   Restrict egress, especially from federation and metadata retrieval
    components.
-   Store secrets in Vault/KMS or approved secret-management
    integration.
-   Encrypt traffic in transit and sensitive data at rest.
-   Separate production from non-production credentials and
    infrastructure.
-   Patch supported dependencies and base images under a defined SLA.

### 9.7 Secure development lifecycle

-   Threat model every major trust boundary and authentication flow.
-   Require peer review for security-sensitive code.
-   Run static analysis, dependency scanning, secret scanning and
    container scanning in CI.
-   Run dynamic testing and API security testing before release.
-   Maintain protocol conformance tests.
-   Test negative cases and abuse cases, not only successful login.
-   Require independent penetration testing before production and after
    material security changes.
-   Track findings to verified remediation.
-   Prohibit production release with unresolved critical vulnerabilities
    or unapproved high-risk exceptions.

------------------------------------------------------------------------

## 10. Data requirements and retention

### 10.1 Core logical entities

  -------------------------------------------------------------------------
  Entity                  Purpose                   Key controls
  ----------------------- ------------------------- -----------------------
  Tenant                  Organization              Immutable ID, status,
                          configuration             audited changes

  Identity provider       External federation       Approved issuer, tenant
                          settings                  ID, protected
                                                    credentials

  Application/client      Registered relying party  Exact callbacks,
                          or service                audience, grant and
                                                    scope allowlists

  Principal               Minimal internal identity Stable internal ID,
                                                    minimal attributes

  External identity       Provider subject mapping  Unique issuer/subject
                                                    namespace

  Membership              Principal-to-tenant       Tenant-scoped status
                          access                    

  Application grant       Client-to-API access      Tenant/resource scoped
                                                     and approved

  Scope                   API permission            Resource-specific and
                                                    least privilege

  Session                 Central SSO session       Secure lifecycle and
                                                    expiry

  Refresh token           Long-lived renewal        Hash-only storage,
                          credential                rotation and replay
                                                    detection

  Signing key metadata    Public key lifecycle      Private material
                          metadata                  external to ordinary DB

  Authentication event    Login and assurance       No raw tokens or
                          evidence                  credentials

  Audit event             Administrative/security   Tamper-evident
                          activity                  retention
  -------------------------------------------------------------------------

### 10.2 Data minimization

Do not store upstream access tokens unless a documented integration
requires them and security/privacy approval is obtained. Do not store
passwords, MFA secrets, recovery codes or unnecessary profile
attributes.

### 10.3 Retention

Define retention separately for: - Authentication events. -
Administrative audit events. - Security alerts. - Session and
refresh-token records. - Operational logs and traces. - Backup
snapshots.

Retention must satisfy applicable legal, contractual and enterprise
policies. Expired sessions and refresh tokens should be purged or
archived according to an approved policy. Deletion must not destroy
records subject to a legal hold or mandatory security retention
requirement.

------------------------------------------------------------------------

## 11. Suggested logical data constraints

The detailed physical schema will be maintained in a separate database
design. At minimum:

-   Every entity has a stable primary key.
-   Tenant-owned entities carry `tenant_id`.
-   Unique constraints include tenant context where appropriate.
-   External identity mapping has a unique constraint over the canonical
    issuer and immutable subject namespace.
-   Application redirect URIs are stored and compared as exact approved
    values.
-   Refresh-token records store hashes, family identifiers,
    issue/expiry/revocation timestamps and reuse state.
-   Session records store opaque identifiers or secure hashes,
    principal, tenant, client and lifecycle timestamps.
-   Audit records have immutable event identifiers and correlation IDs.
-   Foreign keys prevent cross-tenant references.
-   Database roles follow least privilege.
-   Schema migrations are versioned and reviewed.

------------------------------------------------------------------------

## 12. User journeys and acceptance scenarios

### 12.1 Successful first-time login

**Given** an active tenant with an approved Entra provider and an
enabled application,\
**When** an eligible user initiates login, authenticates with Entra and
returns a valid OIDC response,\
**Then** Central IAM validates the response, resolves the principal and
membership, evaluates assurance and issues a token for the registered
audience.

### 12.2 Existing SSO session

**Given** a valid Central IAM session,\
**When** the user opens another authorized application,\
**Then** Central IAM may reuse the session without another credential
prompt, subject to tenant policy, client access and assurance freshness.

### 12.3 Unknown tenant

**Given** a login request references an unapproved or unknown tenant,\
**When** the request reaches Central IAM,\
**Then** authentication is denied without fetching arbitrary provider
metadata or disclosing sensitive tenant configuration.

### 12.4 Invalid upstream token

**Given** an upstream response contains an invalid signature, issuer,
audience, nonce, expiry or tenant context,\
**When** Central IAM validates it,\
**Then** the response is rejected and a security event is recorded
without logging the raw token.

### 12.5 MFA evidence unknown

**Given** a tenant requires a minimum assurance level,\
**When** the provider evidence is missing or cannot be mapped
confidently,\
**Then** the assurance result is `unknown` and Central IAM must not mark
MFA as satisfied; it denies or requests an approved step-up flow
according to policy.

### 12.6 Cross-tenant access attempt

**Given** a principal belongs to Tenant A,\
**When** the principal attempts to use a Tenant B resource without a
valid Tenant B membership and authorization,\
**Then** access is denied and the event is auditable.

### 12.7 Wrong API audience

**Given** a token issued for API A,\
**When** the token is presented to API B,\
**Then** API B rejects it because the audience does not match.

### 12.8 Refresh-token replay

**Given** a refresh token has already been rotated,\
**When** the old token is presented again,\
**Then** reuse is detected and the configured token-family/session
response is executed and audited.

### 12.9 Tenant suspension

**Given** a tenant is suspended,\
**When** a new authorization or token issuance request is made for that
tenant,\
**Then** the request is denied. Existing access-token residual validity
is handled by short TTL and any configured online policy/revocation
checks.

### 12.10 Signing-key rotation

**Given** a new signing key is introduced,\
**When** the key becomes active,\
**Then** JWKS publishes the required public keys, validators accept
tokens signed by currently trusted keys, and retired keys are removed
only after the defined overlap and token-lifetime window.

------------------------------------------------------------------------

## 13. Observability and operational requirements

### 13.1 Metrics

At minimum expose: - Login attempts and success/failure rate. -
Authorization requests and latency. - Token exchanges and failures. -
Refresh requests, rotation and reuse detections. - Active sessions and
session-store errors. - Tenant/provider lookup latency. - Upstream IdP
errors and timeouts. - JWKS refresh outcomes. - Database pool
utilization, query latency and errors. - Redis latency, availability and
memory. - Audit outbox depth and delivery lag. - CPU, memory, pod
restarts and saturation. - Rate-limit events and suspicious traffic.

Metrics must not include high-cardinality user identifiers or sensitive
claims.

### 13.2 Logging and tracing

-   Use structured logs with timestamp, severity, service, environment,
    correlation ID and safe event context.
-   Redact Authorization headers, cookies, authorization codes, access
    tokens, refresh tokens, client secrets and private key material.
-   Propagate trace/correlation context across internal services.
-   Restrict log access and apply retention controls.
-   Ensure logs cannot be used to reconstruct bearer credentials.

### 13.3 Alerting

Create alerts for: - Authentication failure spikes. - Invalid
signature/issuer/audience spikes. - Cross-tenant access denials or
suspicious patterns. - Refresh-token reuse. - Signing-key lifecycle
failures. - IdP outages or elevated latency. - Database or Redis
saturation. - Audit pipeline delivery failures. - High error rates or
elevated p95/p99 latency. - Unusual administrative activity. -
Vulnerability or certificate expiry thresholds.

### 13.4 Operational runbooks

Maintain runbooks for: - Tenant/provider onboarding and suspension. -
Application registration and client credential rotation. - Signing-key
rotation and emergency key compromise. - Entra outage and federation
troubleshooting. - Refresh-token replay incident. - Suspected tenant
isolation breach. - Database failover and point-in-time recovery. -
Redis outage. - Kubernetes deployment rollback. - SIEM/audit pipeline
failure. - Security incident containment and evidence preservation.

------------------------------------------------------------------------

## 14. Availability, backup and disaster recovery

-   Deploy multiple application replicas across failure domains.
-   Use readiness and liveness probes that do not expose sensitive
    diagnostics.
-   Configure graceful shutdown and connection draining.
-   Use a highly available PostgreSQL design with tested failover.
-   Back up PostgreSQL with point-in-time recovery capability.
-   Back up and protect key-management configuration and recovery
    material according to security policy.
-   Define Redis persistence/replication according to its role; do not
    treat cache as durable identity storage.
-   Test restore procedures regularly.
-   Define and approve RPO and RTO based on business impact.
-   Test loss of a pod, node, zone, database primary, Redis node and
    upstream IdP.
-   Ensure key recovery and rotation are included in disaster-recovery
    exercises.

------------------------------------------------------------------------

## 15. Deployment and environment requirements

Environments: - Development. - Integration. - QA/security testing. -
Staging/pre-production. - Production.

Requirements: - Separate tenant test data, credentials, signing keys and
secrets across environments. - Production data must not be copied into
lower environments unless formally approved and protected. - Use
versioned, immutable container images and Helm artifacts. - Deploy
through an approved CI/CD pipeline with security gates. - Require code
review and release approval. - Use automated database migrations with
compatibility and rollback planning. - Apply Kubernetes RBAC,
NetworkPolicies, pod security controls, resource requests/limits and
disruption budgets. - Use anti-affinity/topology spread for replicas. -
Protect administrative and operational endpoints from public exposure. -
Use TLS for all external and internal communication where supported by
the deployment architecture.

------------------------------------------------------------------------

## 16. Integration requirements for applications

Each application integration package must document:

1.  OIDC discovery URL.
2.  Client ID and client type.
3.  Authorization Code + PKCE integration.
4.  Exact redirect and logout URIs.
5.  Required scopes and API audience.
6.  Secure session/cookie implementation.
7.  Token validation rules for backend APIs.
8.  Error and logout handling.
9.  Tenant resolution behavior.
10. Resource/scope enforcement and object-level authorization.
11. Security logging and correlation ID propagation.
12. Development, test and production configuration.

Web applications, including SPAs, must integrate through a BFF in the
MVP. Native applications must use Authorization Code + PKCE through
the system browser and follow platform-specific secure token storage
guidance. Every integration must use `sub` (never email or UPN) as the
user key, request the target API with the `resource` parameter, and
implement back-channel logout if it keeps a server-side session. Confidential backend clients must authenticate using
an approved method. Client secrets must never be embedded in browser
code or mobile application packages.

------------------------------------------------------------------------

## 17. Testing and quality gates

### 17.1 Required test categories

-   Unit tests for policy and mapping logic.
-   Integration tests for PostgreSQL, Redis, Vault/KMS and Entra test
    tenants.
-   OIDC/OAuth protocol conformance tests.
-   End-to-end login, logout, refresh and SSO tests.
-   Negative token validation tests.
-   Tenant isolation and IDOR tests.
-   Authorization and privilege escalation tests.
-   CSRF, redirect, replay and session fixation tests.
-   Refresh-token rotation and reuse tests.
-   Key rotation and emergency revocation tests.
-   MFA assurance and step-up tests.
-   Rate-limit and abuse tests.
-   Dependency, SAST, DAST, container and secret scanning.
-   Load, soak, spike and stress tests.
-   Chaos/failure and disaster-recovery tests.
-   Backup restoration tests.
-   Accessibility and usability tests for login/admin flows.

### 17.2 Release gates

Production release is blocked if any of the following apply:

-   A known critical vulnerability remains unresolved.
-   A high-severity vulnerability remains without an explicitly
    approved, time-bound exception and compensating controls.
-   Cross-tenant isolation tests fail.
-   Invalid signatures, issuer, audience or expiry are accepted.
-   Refresh-token replay protection fails.
-   Secrets or bearer tokens are exposed in logs or telemetry.
-   Key rotation or emergency revocation is untested.
-   Audit events can be silently lost for security-critical operations.
-   Backup restoration has not been demonstrated.
-   Required load and resilience tests do not meet approved SLOs.
-   Independent security assessment has not been completed or its
    release-blocking findings remain open.

Exceptions must identify the risk, impact, compensating controls, owner,
expiry date and approving authority. An exception must never silently
weaken tenant isolation, cryptographic validation or authentication
boundaries.

------------------------------------------------------------------------

## 18. Proposed initial service-level objectives

These are planning targets, not commitments until validated and
approved.

  -----------------------------------------------------------------------
  Service indicator                   Proposed initial target
  ----------------------------------- -----------------------------------
  Monthly availability                99.95%

  Internal token validation           Local validation; no Central IAM
                                      network call on normal API request

  IAM API latency                     Establish endpoint-specific p95/p99
                                      targets through benchmark

  Recovery point objective            Business-approved; propose 5
                                      minutes or better for critical
                                      identity state

  Recovery time objective             Business-approved; propose 60
                                      minutes or better

  Critical security incident          Defined by enterprise incident
  acknowledgement                     response policy

  Audit delivery                      Durable delivery with alerting on
                                      lag/failure

  Key rotation                        Documented routine and emergency
                                      process tested before production
  -----------------------------------------------------------------------

SLOs must define measurement window, exclusions, dependency assumptions
and error-budget policy.

------------------------------------------------------------------------

## 19. Risks and mitigations

  ---------------------------------------------------------------------------
  Risk                    Impact                      Mitigation
  ----------------------- --------------------------- -----------------------
  Custom authorization    Enterprise-wide             Use maintained
  server defect           authentication compromise   libraries, conformance
                                                      tests, independent
                                                      review and penetration
                                                      testing

  Incorrect tenant        Cross-tenant access         Trusted tenant mapping,
  resolution                                          strict validation and
                                                      isolation tests

  Weak external identity  Account collision or        Immutable provider
  key                     takeover                    identifiers; no
                                                      email-based identity
                                                      key

  MFA evidence            Sensitive access without    Provider-specific
  misinterpretation       required assurance          assurance mapping,
                                                      unknown state and
                                                      fail-closed policy

  Signing-key compromise  Forged access tokens        KMS/HSM-backed keys,
                                                      restricted access,
                                                      rotation and emergency
                                                      revocation

  Refresh-token replay    Session takeover            Hash-only storage,
                                                      rotation, family
                                                      revocation and alerting

  JWT revocation delay    Access persists after       Short TTL and selective
                          logout/disablement          online checks for
                                                      high-risk operations

  IdP outage              Login disruption            Resilience, clear
                                                      dependency health,
                                                      controlled recovery; do
                                                      not bypass
                                                      authentication

  Database outage         Login/session/token service HA database, pooling,
                          disruption                  backup and tested
                                                      failover

  Redis outage            Session/transaction/cache   Define durable source
                          degradation                 of truth and safe
                                                      failure behavior

  Audit pipeline failure  Loss of security evidence   Transactional outbox,
                                                      retries, monitoring and
                                                      durable storage

  Excessive               Platform becomes a          Local API JWT
  centralization          bottleneck                  validation and
                                                      horizontal scaling

  Misconfigured           Authorization-code theft or Exact redirect
  application callback    redirect attack             allowlist and change
                                                      approval

  Privileged              Tenant-wide configuration   Strong assurance, least
  administrator           compromise                  privilege, dual control
  compromise                                          and audit
  ---------------------------------------------------------------------------

------------------------------------------------------------------------

## 20. Dependencies and assumptions

### Dependencies

-   Microsoft Entra tenant and application registration.
-   Approved Entra configuration and Conditional Access policy.
-   Kubernetes platform and network ingress.
-   PostgreSQL HA service.
-   Redis HA service, if used.
-   Vault/KMS or equivalent signing-key protection.
-   Enterprise logging, monitoring and SIEM.
-   Application teams for OIDC integration and resource-level
    authorization.
-   Security team for threat model, review and penetration testing.
-   Operations team for backup, restore, incident response and SLO
    ownership.

### Assumptions

-   Entra ID is the initial upstream identity provider.
-   Central IAM does not store user passwords.
-   The enterprise controls user lifecycle and MFA through its IdP.
-   Central IAM maintains only minimal principal mappings and
    memberships.
-   Membership, tenant application access and resource/scope grants are sufficient for the first release; full tenant RBAC is deferred.
-   Resource-level authorization remains in each application/API.
-   The deployment is self-hosted on Kubernetes.
-   The preferred implementation stack is Python/FastAPI and PostgreSQL.
-   All numerical capacity and performance targets require workload
    validation.

------------------------------------------------------------------------

## 21. Decisions and remaining approvals

### 21.1 Resolved by the ADR register

| Decision | Resolution |
|---|---|
| Entra tenant onboarding | Default: one platform multi-tenant Entra app, consented per customer directory, tenant-specific authority, certificate credential (ADR-018). Alternative per tenant: the customer's own app registration with a client secret held in Azure Key Vault, whose expiry and health Central IAM monitors (ADR-036, ADR-039) |
| Guest users | Supported only where tenant policy `allow_guest_users=true`; default off (ADR-019) |
| JIT principal creation | Off by default; `JIT_APP_ROLE` mode gated by Entra app-role assignment (ADR-020) |
| Membership assignment | `PREPROVISIONED` by Entra `oid` (default) or `JIT_APP_ROLE`; optional per-application assignment (ADR-020, ADR-030) |
| Tenant-delegated administration | Deferred; platform administrators only (ADR-029) |
| MFA assurance | Conditional Access authentication context (`acrs`) mapped per tenant; `UNKNOWN` never satisfies MFA (ADR-022; verification gate before Sprint 2 exit) |
| Access-token lifetime | 5 minutes default, 15 minutes platform maximum (ADR-024) |
| Session lifetime | SSO idle 2 h / absolute 12 h default; platform maximum 8 h / 24 h (ADR-024) |
| Signing algorithm | RS256, RSA 3072, Azure Key Vault HSM key, 90-day rotation (ADR-024, ADR-039) |
| Key custody | Azure Key Vault (Premium, HSM-backed; AKS Workload Identity) for token signing, the Entra certificate credential, HMAC keys and customer client secrets (ADR-011, ADR-024, ADR-039) |

### 21.2 Still requiring business or operational approval

| Decision | Recommendation |
|---|---|
| Public hostname and DNS | Approve the canonical issuer per environment (`https://<iam-host>/iam`) before any client is configured; it cannot change afterwards |
| RPO/RTO | Obtain business impact approval (proposed RPO ≤ 5 min, RTO ≤ 60 min) |
| Availability SLO | Approve the 99.95% target and dependency assumptions |
| Audit retention | Approve retention (proposed: auth events 1 year online + archive; admin audit 7 years archive), immutability and SIEM target |
| Capacity | Define registered users, peak concurrent logins, token RPS and growth forecast |
| Compliance | Identify contractual, regulatory and enterprise control obligations |

None of the 21.2 items block Sprint 0–2 engineering. All of them block production go-live.

------------------------------------------------------------------------

## 22. Delivery phases and exit criteria

The single delivery roadmap, with sprint scope and exit criteria, is the Blueprint sprint plan (`docs/04-Central-IAM-Production-Architecture-Development-Blueprint-v1.2.md` §20), per ADR-034. The business exit criteria that roadmap must satisfy are the release gates in §17.2 and the definition of done in §23.

------------------------------------------------------------------------

## 23. Definition of done

The Central IAM MVP is considered complete only when:

-   A user can authenticate through an approved Entra tenant and reach
    a second application through SSO without re-authenticating.
-   Logout ends the SSO session and notifies registered applications.
-   Central IAM validates the upstream identity and authentication
    response.
-   A stable internal principal and tenant membership are resolved.
-   Tenant and application access policies are enforced.
-   Central IAM issues a correctly scoped, audience-bound access token.
-   An application can establish a secure session.
-   An API can validate the token locally and enforce resource
    authorization.
-   Refresh rotation, replay detection, revocation and logout work.
-   MFA assurance is evaluated without falsely claiming MFA completion.
-   Service-to-service access is restricted to registered clients and
    scopes.
-   Tenant isolation, security and protocol tests pass.
-   Observability, audit, backup, restore and operational runbooks are
    in place.
-   Performance and resilience meet approved production targets.
-   Independent security review and required release approvals are
    complete.

------------------------------------------------------------------------

## 24. Standards and reference baseline

The implementation team must use the current versions and applicable
profiles of the following standards and guidance, confirming exact
applicability during detailed design:

-   OAuth 2.0 Authorization Framework --- RFC 6749.
-   OAuth 2.0 Security Best Current Practice --- RFC 9700.
-   OpenID Connect Core 1.0.
-   OpenID Connect Discovery 1.0.
-   JSON Web Token (JWT) --- RFC 7519.
-   JSON Web Key (JWK) --- RFC 7517.
-   JSON Web Key Set (JWKS) --- RFC 7517.
-   JWT Profile for OAuth 2.0 Access Tokens --- RFC 9068.
-   Resource Indicators for OAuth 2.0 --- RFC 8707.
-   OAuth 2.0 Authorization Server Issuer Identification --- RFC 9207.
-   OAuth 2.0 Authorization Server Metadata --- RFC 8414.
-   JWT Profile for OAuth 2.0 Client Authentication --- RFC 7523.
-   OAuth 2.0 Mutual-TLS Client Authentication --- RFC 8705.
-   OAuth 2.0 for Native Apps --- RFC 8252.
-   JSON Web Token Best Current Practices --- RFC 8725.
-   OpenID Connect RP-Initiated Logout 1.0 and Back-Channel Logout 1.0.
-   Proof Key for Code Exchange (PKCE) --- RFC 7636.
-   OAuth 2.0 Token Revocation --- RFC 7009.
-   OAuth 2.0 Token Introspection --- RFC 7662, where applicable.
-   OWASP Application Security Verification Standard.
-   OWASP OAuth 2.0 Security Cheat Sheet.
-   OWASP API Security Top 10.
-   Microsoft Entra documentation for OIDC, token validation,
    Conditional Access and authentication context.
-   Kubernetes security and workload-hardening guidance.

Standards references are implementation guidance, not a claim of
certification or conformance. The system must be tested against the
exact profiles and requirements it declares.

------------------------------------------------------------------------

## 25. Final product direction

The first release should deliver a secure, standards-based Central IAM
foundation with:

1.  Multi-tenant Entra federation.
2.  Central OIDC login and SSO.
3.  Minimal principal mapping and tenant membership.
4.  Central IAM JWT access-token issuance and JWKS.
5.  Rotating opaque refresh tokens and server-side sessions.
6.  Tenant membership, application access and API resource/scope grants; full tenant RBAC is deferred.
7.  Delegated MFA with explicit authentication assurance evaluation.
8.  Secure application registration and service-client authentication.
9.  Auditing, monitoring, high availability and disaster recovery.
10. Security, protocol, isolation, performance and resilience testing.

Full user management, custom MFA, SCIM, additional IdPs and advanced
authorization should be separate future capabilities.

**Production release principle:** No feature deadline or convenience
requirement may override tenant isolation, cryptographic validation,
least privilege, secure token handling or mandatory security review. Any
exception must be explicit, time-bound, risk-assessed and approved by
the designated authority.
