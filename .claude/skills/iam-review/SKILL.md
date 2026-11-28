---
name: iam-review
description: Review Central IAM code or DDL changes against the project's security ADRs (tenant isolation and RLS context, Entra identity key, OAuth/OIDC protocol rules, token and session handling, audit write path, admin authorization, DDL rules). Use when reviewing a diff, branch, PR or files that touch authentication, tokens, sessions, tenant context, admin APIs, the database or migrations, or when asked for an IAM/security review.
allowed-tools: Read Grep Glob Bash(git diff *) Bash(git status *) Bash(git log *) Bash(git show *)
---

# IAM review

Review changes to the Central IAM service against its accepted design. The rules come from `docs/05-Central-IAM-ADR-Design-Gap-Resolutions-v1.0.md` (ADR), the SDD and the DDD. Cite them in every finding.

## 1. Scope the change
- Diff: in `iam_api/`, run `git diff` (unstaged), `git diff --staged`, or `git diff <base>...HEAD` for a branch. If the user named files, a PR or a range, review that.
- If the repo has no commits yet, review the files the user names, or the changed files they point to.
- Read each changed file in full, plus whatever it calls, before judging it. Don't review only the diff lines.
- Skip pure formatting.

## 2. Checklist
Check every item that applies to the change. Items marked **[block]** are release-blocking if violated.

### Tenant isolation and database access (DDD §7–8, ADR-014, ADR-027)
- **[block]** The app connects as `central_iam_runtime`. There is no owner or superuser DSN in code, config or compose.
- **[block]** Tenant-scoped SQL runs inside a transaction after `central_iam.set_request_context(tenant_id, actor_id)`. Context is never set from raw request fields and never survives the transaction. Watch for pooled connections, `autocommit=True` and context set outside `BEGIN`.
- **[block]** Tenant context comes only from trusted server-side state: an authenticated token, a resolved tenant, or the bound authorization transaction. Never from a header, query parameter, cookie or body field.
- Pre-tenant lookups use only the `central_iam.resolve_*` functions.
- **[block]** All SQL is parameterized. No f-strings or `%`/`+` building SQL from input; dynamic identifiers come from allowlists.
- Object-level authorization: the resource is checked to belong to the caller's tenant, not just that a scope is present.

### Audit (ADR-013, ADR-027)
- **[block]** Every administrative mutation calls `record_audit_event()` in the **same** transaction as the change. Audit failure must roll back the change.
- There is no direct `INSERT` into `audit_events`, `auth_events` or `audit_export_outbox`.
- Actor attribution comes from context; no actor ID is taken from the request body.
- Before/after snapshots are allowlisted and redacted.

### Identity and federation (ADR-018, ADR-019, ADR-020, ADR-021)
- **[block]** Users are resolved by (tenant-specific issuer, `oid`). There is no lookup or linking by `sub`, email, UPN or display name.
- The Entra authority is the tenant-specific `https://login.microsoftonline.com/{tid}/v2.0`. Never `common` or `organizations`. Metadata and JWKS are fetched only from configured URLs; no token-supplied `jku`/`x5u`.
- The ID token is validated for signature (allowlisted alg), exact issuer, `tid` equal to the configured directory, audience, `exp`/`nbf`/`iat` (±60 s), nonce, and single-use state bound to the transaction cookie.
- Memberships: no membership is created on login unless the tenant mode is `JIT_APP_ROLE` and the required app role is present. Guests are denied unless policy allows them, and a missing `acct` claim is treated as guest.

### OAuth/OIDC protocol (ADR-024, ADR-025, ADR-032; RFC 9700, 9068, 8707, 9207, 7636)
- **[block]** PKCE `S256` is required for every `authorization_code` client; `plain` is rejected.
- **[block]** `redirect_uri` uses exact string match against registered URIs. No prefix or wildcard matching. Errors before client and redirect validation never redirect.
- `state` is required; `nonce` is required with `openid`; `offline_access` is rejected; `response_type=code` only.
- `resource` (RFC 8707): each access token has exactly one audience, and its scopes belong to that resource.
- Authorization responses include `iss` (RFC 9207). Token responses set `Cache-Control: no-store`. Errors follow RFC 6749 §5.2.
- Client authentication follows the type rules:
  - `private_key_jwt`: `aud` must be exactly the issuer, `exp` ≤ 5 min, `jti` replay cache that fails closed if Redis is down.
  - `client_secret_basic`: constant-time digest comparison.
  - `SERVICE` apps: `client_credentials` only. `NATIVE`: `none` + PKCE. No public SPA clients.
- `client_credentials`: the tenant comes from `service_tenant_id`, never from the request. No ID token, refresh token or session is created.

### Tokens and sessions (ADR-010, ADR-016, ADR-017, ADR-024)
- **[block]** Access tokens use RS256, header `typ: at+jwt`, a single string `aud`, and the required claims (`iss sub aud client_id tenant_id scope iat exp jti`, plus `auth_time acr sid` for humans). There is no `token_use` claim.
- **[block]** Tokens are signed only at `/iam/token`, through Vault. There is no local or fallback signing key.
- **[block]** Resource-side validation rejects any `typ` other than `at+jwt`. ID tokens are never accepted as access tokens. Unknown `kid` triggers one JWKS refresh, then rejection.
- **[block]** Authorization codes: 256-bit random, digest stored, 60 s, consumed atomically once. Replay revokes the family the code produced.
- **[block]** Refresh tokens: only HMAC digests stored; rotated on every use under a row lock (`SELECT … FOR UPDATE`); replay revokes the family and application session; no grace period; families never outlive the SSO session.
- Every refresh and every SSO-session reuse re-runs the full authorization decision (SDD §3.2): tenant, app, access, IdP, principal, membership, assignment, resource, grants, assurance.
- The SSO cookie is `__Host-`, Secure, HttpOnly, SameSite=Lax; only its digest is stored; it is rotated on login and step-up.
- Logout: `post_logout_redirect_uri` must match exactly; otherwise show the signed-out page. Back-channel logout tokens are `typ: logout+jwt` with no `nonce`, delivered through the outbox.
- Lifetimes stay within the platform maximums (SDD §7.3.1). Clients cannot extend them.

### Assurance (ADR-022)
- `UNKNOWN` never satisfies MFA. Only a `SATISFIED` policy result allows the request.
- MFA is never inferred from a successful login. The assurance level comes only from mapped `acrs` or verified `amr`.

### Platform administration (ADR-029, ADR-030)
- Admin endpoints require an access token for the admin audience **and** an online check of `platform_admin_assignments` on every request.
- The role matrix (SDD §13.3) is enforced. There is no self-grant, no self-approval and no `SUPER_ADMIN`.
- High-impact operations require `auth_time` within 15 minutes.
- When `assignment_required` is set, it is enforced at authorization, SSO reuse and refresh.

### Secrets, logging and errors
- **[block]** Logs, traces, metrics, exceptions and audit records never contain raw tokens, codes, cookies, client secrets, client assertions, PKCE verifiers, private keys or `Authorization` headers.
- No hardcoded secrets or production defaults. Secrets come from configuration or Vault.
- Error responses don't reveal whether a user, tenant or identity exists, and contain no stack traces.
- Cryptography uses maintained libraries only; random values come from `secrets`. No hand-rolled JWT/JOSE parsing.

### DDL changes (DDD §11)
- **[block]** No edit to a DDL script already applied to a shared environment. Changes are new forward scripts (`011_…`).
- New tenant-scoped tables have `tenant_id`, composite tenant-aware FKs, `ENABLE` + `FORCE ROW LEVEL SECURITY` and the isolation policy.
- New mutable tables get the actor FKs and metadata trigger. Grants are least-privilege, with nothing granted to `PUBLIC`.
- `iam_api/tests/db/security_checks.sql` is updated to cover the change, and `iam_api/scripts/verify_ddl.sh --fresh` should pass. Ask the user to run it if you can't.

### Tests
- New authorization, token, session or tenant logic has negative tests: wrong tenant, expired, replayed, revoked, wrong audience, missing or invalid PKCE/state/nonce, and concurrent refresh.

## 3. Report
Report only real, verified problems. For each finding give:
- **Severity**: `BLOCKER` (a [block] item or an exploitable defect), `HIGH`, `MEDIUM` or `LOW`.
- **Location**: `path:line`.
- **Rule**: the ADR, SDD/DDD section or RFC it violates.
- **Problem and impact**: what is wrong and a concrete failure or attack scenario.
- **Fix**: the specific change.

Order findings by severity. End with a one-line verdict: `BLOCKED` (any BLOCKER), `CHANGES REQUESTED` or `APPROVED`. List checklist areas you couldn't verify (for example "DDL check not run") instead of assuming they pass. If there are no findings, say so plainly.

Do not modify files during a review unless the user asks for fixes.
