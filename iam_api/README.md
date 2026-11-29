# Central IAM API

Sprint 0 foundation. It is not yet an OAuth/OIDC implementation. It provides:
- an application factory (`app.main:create_app`) with typed settings;
- JSON logs with credential redaction, correlation IDs, security headers and problem-details errors;
- an async PostgreSQL pool whose only entry points are tenant-scoped or platform transactions (`app/core/database.py`);
- a Redis client;
- liveness and readiness endpoints.

The service refuses to start if its database login is a superuser, has `BYPASSRLS`, or is a member of any privileged Central IAM role: owner, migrator, tenant resolver, audit writer or partition manager.

## Configuration

Settings are environment variables; see `app/core/config.py`.

- `ENVIRONMENT` is **required** (`local`, `integration`, `qa`, `staging`, `production`). There is no default, so a deployment can't silently run in local mode.
- Outside `local`, startup fails unless `POSTGRES_SSLMODE=verify-full` (the default) and `REDIS_URL` uses `rediss://`.
- API docs are served only when `ENVIRONMENT=local` and `ENABLE_API_DOCS=true`.
- Outside `local`, `TRUSTED_PROXIES` (ingress IPs/CIDRs whose `X-Forwarded-*` headers are trusted, never `*`) and `ADMIN_CLIENT_IDS` (the admin console's client IDs) are also required.
- `MAX_REQUEST_BODY_BYTES` defaults to 1 MiB; larger requests get `413`.
- `CLIENT_SECRET_HMAC_KEYS` (optional, from Azure Key Vault): HMAC keys for client-secret digests. See *Applications and client credentials*.
- `KEY_VAULT_NAMES` (optional): comma-separated Azure Key Vault names that `akv:`/`akv-key:` references may use (ADR-039). Key Vault credentials are never configured: on AKS the Azure SDK uses Workload Identity; locally, `az login` against a dev Key Vault. `KEY_VAULT_DNS_SUFFIX` defaults to `vault.azure.net`.
- Invalid configuration fails startup with field names and reasons only. Values such as passwords are never printed.

## Layout

| Path | Contents |
|---|---|
| `app/core/` | `config`, `logging`, `errors`, `database`, `cache`, `request_context` |
| `app/middleware/` | Correlation ID, security headers, unhandled-error handling (pure ASGI) |
| `app/api/` | Routers (`health`) |
| `tests/unit/` | Fast tests, no Docker |
| `tests/integration/` | Real PostgreSQL 15 + Redis via testcontainers; DDL applied; app runs as `central_iam_runtime` |
| `tests/db/` | SQL security checks for the DDL |
| `migrations/` | DDL baseline 000–010 |
| `scripts/` | `apply_ddl.sh`, `verify_ddl.sh`, `check.sh` |

## Development (uv)

```sh
cd iam_api
uv sync                       # create .venv from uv.lock
uv run pytest -m "not integration"   # fast tests
uv run pytest                 # all tests (needs Docker)
scripts/check.sh              # the full local quality gate
scripts/check.sh --fast       # lint + types + unit tests
```

`scripts/check.sh` is the quality gate until CI exists. It runs:
- a check that dependencies match the lock file;
- `ruff check` and `ruff format --check`;
- `mypy --strict`;
- pytest with ≥ 90% branch coverage;
- the DDL security checks in a fresh container;
- `pip-audit`;
- a gitleaks secret scan (local binary, or a pinned Docker image).

A CI pipeline should run exactly this script.

On Colima, the integration tests set `TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=/var/run/docker.sock` automatically.

## Platform bootstrap (once per environment)

The bootstrap creates the platform tenant, its Entra IdP record and the initial platform administrators (ADR-029). Locally:

```sh
iam_api/scripts/bootstrap.sh \
  --entra-tenant-id <platform Entra directory (tenant) ID> \
  --admin <your Entra object ID>:PLATFORM_ADMIN,SECURITY_ADMIN:"Your Name"
```

- It prints the `platform_tenant_id` and each admin's `principal_id` as JSON. Use the `principal_id` with `dev_token.sh mint --sub`.
- `--admin` takes `OID[:ROLES][:NAME]` and can be repeated. Roles default to `PLATFORM_ADMIN,SECURITY_ADMIN`.
- Outside local, at least two people are required, with `PLATFORM_ADMIN` and `SECURITY_ADMIN` held by different administrators.
- `--assurance-context c1=MFA` maps a Conditional Access authentication context for the platform directory (ADR-022).
- It refuses to run a second time.
- The wrapper enables the `central_iam_migrator` login with a random one-time password and disables it again on exit. Other environments run `python -m app.ops.bootstrap` as a Kubernetes Job, with migrator credentials from their secret store.

Where to find the IDs: Entra admin center → **Overview** gives the directory (tenant) ID; **Users** → *you* gives your **Object ID**.

## Customer-owned Entra apps and client secrets (ADR-036, ADR-039)

When a client provides its own Entra app registration (client ID + client secret), configure the tenant's identity provider as a customer app. Central IAM stores **only an Azure Key Vault reference**, never the secret:

```json
POST /iam/api/v1/admin/tenants/{tenant_id}/identity-providers
{
  "provider_name": "Acme Entra",
  "entra_tenant_id": "<client's directory ID>",
  "app_ownership": "CUSTOMER_APP",
  "entra_client_id": "<client's application (client) ID>",
  "client_auth_method": "CLIENT_SECRET",
  "client_secret_reference": "akv:kv-ciam-prod/tenant-acme-entra"
}
```

The reference is `akv:<vault-name>/<secret-name>` (lowercase), and the vault must be listed in `KEY_VAULT_NAMES`. **The Key Vault secret's value is the client secret, and its expiry date is the secret's expiry**; there are no extra fields.

**Rotation runbook (administrator):**
1. In the client's Entra app registration, create a **new** secret. Keep the old one for now.
2. Add it to Key Vault as a new version of the same secret, with its expiry date (the value is read from your shell, never typed on the command line):
   ```sh
   read -rs NEW_SECRET
   az keyvault secret set --vault-name kv-ciam-prod --name tenant-acme-entra \
     --value "$NEW_SECRET" --expires 2027-03-01T00:00:00Z --output none; unset NEW_SECRET
   ```
3. Wait at least 10 minutes, so Central IAM's 5-minute cache refreshes.
4. Delete the **old** secret in Entra.

No change in Central IAM is needed and there is no downtime. Central IAM reads the expiry from Key Vault, health-checks the credential daily against Entra and alerts before it expires (Sprint 2). `GET /iam/api/v1/admin/identity-provider-credentials/attention` lists every tenant whose credential needs action.

Locally, `client_secret_reference` may be `env:SOME_VARIABLE`, with the value in your `.env`. That form is refused outside local.

## Azure Key Vault (Sprint 2 step 1, ADR-039)

Secrets, signing keys and certificates live in Azure Key Vault. Central IAM reads secrets through `akv:<vault>/<secret>` references, keeps each value at most 5 minutes in memory, and re-reads once when Entra rejects a client secret. Values are never logged or returned by any API.

**Local setup with your dev Key Vault** (one time):
1. Create a vault, for example `kv-ciam-dev` (Premium if you will test HSM signing keys), and grant **yourself** the role *Key Vault Secrets User* (to read) and *Key Vault Secrets Officer* (to write).
2. `az login`.
3. Add `KEY_VAULT_NAMES=kv-ciam-dev` to the repo's `.env`.
4. Store a secret with its expiry (the value is read from your shell, never typed on the command line):
   ```sh
   read -rs SECRET
   az keyvault secret set --vault-name kv-ciam-dev --name tenant-nexgtech-entra \
     --value "$SECRET" --expires 2027-03-01T00:00:00Z --output none; unset SECRET
   ```
5. Check it resolves (prints version and expiry, never the value):
   ```sh
   iam_api/scripts/check_secret.sh akv:kv-ciam-dev/tenant-nexgtech-entra
   ```

`az login` credentials exist on your machine, not inside the API container. To exercise Key Vault through the running API, start the API on the host (`uv run uvicorn app.main:create_app --factory`); in Docker Compose, keep using `env:` references. Without `KEY_VAULT_NAMES`, Key Vault is simply off.

**On AKS:** enable Workload Identity, create a user-assigned managed identity with a federated credential for the API's service account, and grant it *Key Vault Secrets User* on the vault (plus *Key Vault Crypto User* on the signing vault for Sprint 3). No secret, token or certificate for Key Vault is stored anywhere; outside local the API accepts only workload or managed identity.

## Sign-in: /iam/authorize (Sprint 2 step 3)

`GET /iam/authorize` starts the authorization-code flow (SDD §4.1–4.3). It does not issue tokens; it validates the request, finds the user's organization and sends the browser to that organization's Entra directory.

1. **Client and redirect URI first.** Unknown, inactive or `SERVICE` clients, and any `redirect_uri` that isn't registered exactly, get an error page and **never a redirect** (NATIVE loopback URIs may use any port, RFC 8252). Repeated `client_id` or `redirect_uri` is refused.
2. **Then the request**, with errors returned to the app as `error`, `state` and `iss` (RFC 9207): `response_type=code`; PKCE `S256` (always); `state`; `nonce` with `openid`; scopes are OIDC scopes plus scopes of the requested `resource` APIs (RFC 8707); no `offline_access`; `prompt` `none` or `login` (`none` answers `login_required` until SSO sessions exist); numeric `max_age`; no repeated parameters.
3. **Organization** (ADR-021): `tenant_hint` (tenant key), else the `login_hint` email's **verified** domain, else an organization page asking for a work email or organization key. Unknown, unverified and inactive organizations all get the same answer.
4. **Access:** the tenant must be ACTIVE, the app must have ACTIVE access there, every requested `resource` must have an APPROVED grant for the app with each API scope approved (SDD §3.2), and the tenant must have one ACTIVE identity provider; otherwise `access_denied`.
5. **Transaction:** 10 minutes, single use, in Redis under the SHA-256 of a `__Host-ciam_txn` cookie (Secure, HttpOnly, SameSite=Lax). The upstream PKCE verifier is derived from the cookie, never stored.
6. **Redirect to Entra:** the tenant-specific authority, PKCE `S256`, fresh `state` and `nonce`, `response_mode=query`, and `redirect_uri` = `<IAM_ISSUER>/callback/entra`.

Configuration:
- Customer-app identity providers use their own Entra application ID. Platform-app identity providers need `ENTRA_PLATFORM_CLIENT_ID` (the platform's multi-tenant Entra application, ADR-018).
- **Register `http://localhost:8000/iam/callback/entra`** (locally) as a *Web* redirect URI on the Entra app registration. 

- **Assurance (ADR-022):** if the tenant policy needs `MFA` or stronger, authorize asks Entra for the weakest Conditional Access context in the IdP's `assurance_context_map` that is strong enough (a `claims` request for `acrs`). If none is mapped, it answers `access_denied` without sending the user to Entra.

## Sign-in: /iam/callback/entra (Sprint 2 step 4)

Entra sends the browser back here. The callback:

1. **Consumes the transaction** (single use) for this browser's `__Host-ciam_txn` cookie, then checks `state` in constant time. If there is no cookie, the cookie is unknown or the transaction has expired, it shows an error page and never redirects.
2. **Maps Entra errors** to `access_denied` or `server_error`. Entra's text is never echoed.
3. **Redeems the code** at the tenant's Entra token endpoint, using the PKCE verifier derived from the cookie and the client secret from its Key Vault (or local `env:`) reference. If Entra answers `invalid_client`, the secret is re-read once, because it may have been rotated.
4. **Validates the ID token:** signature from the tenant's JWKS, exact issuer, `tid`, audience, lifetime and nonce.
5. **Checks assurance:** a validated sign-in proves `SINGLE_FACTOR`. Higher levels come only from a mapped `acrs` context. MFA is never inferred, and `amr` is not used yet.
6. **Maps the user** by (tenant issuer, `oid`), never by email or UPN.
   - `PREPROVISIONED`: only users added through the admin API can sign in.
   - `JIT_APP_ROLE`: a membership is created on first sign-in when the user has the required Entra app role. The creation is audited.
   - The role is re-checked at every sign-in; a JIT member without it is suspended.
   - Guests are refused unless the policy allows them. A missing `acct` claim counts as a guest.
   - The principal and membership must be ACTIVE, and the app assignment must exist when `assignment_required` is set.
7. **Records** a LOGIN auth event (SUCCESS or DENIED with a reason code) in the same transaction.

There is no authorization code yet (Sprint 3). Locally, a successful sign-in shows a **"Signed in" page** with the name, principal ID, assurance level and whether the SSO session was created, rotated or reused. Outside local, a successful sign-in answers `temporarily_unavailable`. Platform-app identity providers also answer `temporarily_unavailable`, because their Key Vault certificate credential is not built yet; use a `CUSTOMER_APP` IdP.

## SSO sessions (Sprint 2 step 5, ADR-016)

A successful sign-in creates an SSO session and sets `__Host-iam_sso` (Secure, HttpOnly, SameSite=Lax, Path=/, 256 random bits). Only its SHA-256 digest is stored. Idle and absolute lifetimes come from the tenant policy (default 2 h / 12 h, at most 8 h / 24 h).

- **Reuse:** a later `/iam/authorize` from the same browser (any app with access in that tenant) is answered without Entra when the session is active, the user still has access (principal, membership, guest policy, assignment) and the assurance and `max_age` are met. Without hints, the cookie also chooses the tenant.
- **`prompt=none`:** reuse or an error: `login_required`, `interaction_required` (step-up needed) or `access_denied`. **`prompt=login`** and **`max_age=0`** always go to Entra.
- **`max_age`:** checked against the session's `auth_time`, but only if that time was proven (Entra's `auth_time` claim, or a re-authentication Central IAM forced with `prompt=login`). Otherwise Central IAM sends the user to Entra with `prompt=login`.
- **Step-up:** if the policy needs a higher level than the session has, the user goes to Entra with the mapped Conditional Access context. The same session is updated and the cookie rotated.
- **Another user** signing in on the same browser and tenant revokes the previous session.

Try it: sign in once, then open the same authorize URL again (or one for another granted app). The page shows **SSO session: reused**, and Entra is not contacted.

**Try it with your Entra app** (local):
1. Have an ACTIVE tenant with an **ACTIVE policy**. For a first test, set `"minimum_assurance": "SINGLE_FACTOR"` unless you have mapped a Conditional Access context.
2. Give the tenant a `CUSTOMER_APP` IdP with `client_secret_reference: "env:NEXGTECH_ENTRA_SECRET"`, and activate it.
3. Add yourself as a member by your Entra **object ID**: `POST /admin/tenants/{id}/memberships` with `{"oid": "…"}`.
4. Grant an ACTIVE `WEB` application to the tenant, with a registered redirect URI.
5. Open `http://localhost:8000/iam/authorize?client_id=…&redirect_uri=…&response_type=code&scope=openid%20profile&state=s1&nonce=n1&code_challenge=…&code_challenge_method=S256&tenant_hint=<tenant_key>` in a browser.

## Rate limits (Sprint 2 step 7, ADR-040)

Redis counts requests in one-minute windows, per source IP and, where listed, per client. Over the limit the answer is `429` with `Retry-After`: the sign-in error page on browser paths (never a redirect), problem+json `RATE_LIMITED` on the admin API.

| Path | Per IP | Per client |
|---|---|---|
| `/iam/authorize`, `/iam/authorize/organization` | `RATE_LIMIT_AUTHORIZE_PER_IP` = 60 | `RATE_LIMIT_AUTHORIZE_PER_CLIENT` = 1200 |
| `/iam/callback/*` | `RATE_LIMIT_CALLBACK_PER_IP` = 60 | — |
| `/iam/api/v1/admin/*` | `RATE_LIMIT_ADMIN_PER_IP` = 600 | `RATE_LIMIT_ADMIN_PER_CLIENT` = 3000 (validated token's `client_id`) |

- The source IP honours `X-Forwarded-For` only from `TRUSTED_PROXIES`.
- Redis keys hold a SHA-256 of the IP or client ID, never the value.
- If Redis is down, sign-in paths answer `503`, because they need Redis anyway. The admin API keeps working, because every request is still authorized against PostgreSQL. Both cases log an error.

## Admin API (local)

Admin endpoints live under `/iam/api/v1/admin`. Each one needs a Central IAM access token for the admin audience, MFA-level assurance, and an active platform-admin assignment, which is re-checked against the database on every request (ADR-029). Until the token service exists, use the **local-only dev signer** (ADR-035):

```sh
iam_api/scripts/dev_token.sh keygen                        # once: dev key, public half registered
TOKEN=$(iam_api/scripts/dev_token.sh mint --sub <principal-uuid>)
curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/iam/api/v1/admin/me
```

`mint` options: `--scope`, `--acr` (`mfa` by default), `--auth-age` (seconds since authentication; high-impact operations need ≤ 900), `--lifetime` (≤ 900) and `--tenant` (defaults to the platform tenant). The principal must already be a platform admin; the bootstrap job creates the first one. Each `mint` also opens a real 8-hour SSO session for the principal and puts its `sid` in the token, because the admin API requires the token's session to be ACTIVE (Sprint 2 step 6). Revoking that session (for example with `POST /admin/tenants/{platform_tenant_id}/sessions/revoke`) ends the token's access immediately. The private key stays in git-ignored `iam_api/.dev-keys/`. The tool refuses to run outside `ENVIRONMENT=local`, and the service ignores `dev-local:` keys anywhere else.

## Applications and client credentials (Sprint 1 step 5)

Applications are **global** OAuth/OIDC clients under `/iam/api/v1/admin/applications`. `PLATFORM_ADMIN` can write; every admin role can read (SDD §13.3). Every change is audited in the same transaction, and rejected changes (409) are audited as failures.

| Method and path | Purpose |
|---|---|
| `POST /applications` | Register. Central IAM generates the `client_id`; the app starts `PENDING` |
| `GET /applications` · `GET /applications/{id}` | List (filters `status`, `application_type`; keyset paging) · read with `ETag` |
| `PATCH /applications/{id}` | Name, owner, `allow_refresh_tokens`, `backchannel_logout_uri` (`If-Match`) |
| `PUT /applications/{id}/redirect-uris` | Replace the exact login and post-logout redirect URI lists (`If-Match`) |
| `POST /applications/{id}/status` | `ACTIVE`, `DISABLED` or `RETIRED` (`If-Match`) |
| `GET/POST /applications/{id}/credentials` | List or add a client credential |
| `POST /applications/{id}/credentials/{cid}/revoke` | Revoke a credential |

Rules (ADR-025, ADR-026):
- **Types:** `WEB` (server-side app or BFF; `PRIVATE_KEY_JWT` by default, or `TLS_CLIENT_AUTH` / `CLIENT_SECRET_BASIC`), `NATIVE` (public client, `NONE`, PKCE only) and `SERVICE` (`client_credentials` only). There are no browser-only SPA clients.
- **Redirect URIs** are matched exactly, byte for byte: no wildcards or fragments, and schemes are lowercase. `WEB` needs `https://`. `NATIVE` allows https, `http://127.0.0.1` / `http://[::1]` (not `localhost`), or a reverse-domain scheme such as `com.example.app:/callback`.
- **Activation** needs at least one redirect URI (except `SERVICE`) and one active credential (except public clients).
- **Leaving ACTIVE** (disable or retire) is high-impact: it needs authentication within the last 15 minutes (SDD §13). It ends the application's sessions and refresh tokens in every tenant and queues back-channel logout, in the same transaction. Users' Central IAM SSO sessions stay. **Retiring** also revokes all credentials and is final.
- **SERVICE** apps are bound to one tenant (`service_tenant_id`). Registration creates a dedicated `SERVICE` principal with a `SERVICE` membership in that tenant, plus a `PENDING` tenant-access row to be enabled through tenant access. The principal follows the app's status.

Credentials, at most **two active** per application, so they can be rotated:
- `PUBLIC_JWK` for `private_key_jwt` (recommended): RSA ≥ 2048 bits or EC P-256/384/521. Private or symmetric keys are rejected. `kid` defaults to the RFC 7638 thumbprint.
- `CLIENT_SECRET` for `client_secret_basic`: a 256-bit secret generated by Central IAM, **returned once** (`Cache-Control: no-store`) and stored only as an HMAC-SHA-256 digest with its key version. Valid for at most 366 days (default 180).
- `MTLS_CERT_THUMBPRINT` for `tls_client_auth`: the certificate's `x5t#S256`, unique across applications.
- Rotation: add the new credential, update the client, then revoke the old one. Revoking the last usable credential of an `ACTIVE` app is refused.

**Client-secret HMAC key.** `CLIENT_SECRET_HMAC_KEYS="<version>:<base64url key>[,...]"`, each key at least 32 bytes, injected from Azure Key Vault (for example through the AKS Secrets Store CSI driver). The highest version signs new secrets, and older versions still verify. Without it, issuing a client secret returns `503 CLIENT_SECRET_KEY_NOT_CONFIGURED`; `private_key_jwt` is unaffected. Locally, see `.env.example`.

Example: register the Platform Insights UI (`example/ui`) as a `WEB` client and give it a public key.

```sh
APP=$(curl -s -X POST http://localhost:8000/iam/api/v1/admin/applications \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
    "name": "Platform Insights", "owner_reference": "insights-team", "application_type": "WEB",
    "redirect_uris": ["https://localhost:3443/auth/callback"],
    "post_logout_redirect_uris": ["https://localhost:3443/signed-out"],
    "backchannel_logout_uri": "https://localhost:3443/auth/backchannel-logout"}')
APP_ID=$(echo "$APP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')

curl -s -X POST "http://localhost:8000/iam/api/v1/admin/applications/$APP_ID/credentials" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"type\": \"PUBLIC_JWK\", \"jwk\": $(cat public-key.jwk)}"

curl -s -X POST "http://localhost:8000/iam/api/v1/admin/applications/$APP_ID/status" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'If-Match: "1"' \
  -d '{"status": "ACTIVE", "reason": "Ready for local testing"}'
```

Enabling the application for a tenant and assigning users is the next section.

## Tenant application access and assignments (Sprint 1 step 6)

A registered application is usable in a tenant only with an **ACTIVE, unexpired access record** for that tenant (ADR-007, SDD §3.2). Optionally the tenant can **require assignment**: then only members with an active assignment may use the application (ADR-030; an allowlist, not roles). Routes are under `/iam/api/v1/admin/tenants/{tenant_id}/applications` and run in that tenant's RLS scope. `PLATFORM_ADMIN` can write; every admin role can read.

| Method and path | Purpose |
|---|---|
| `GET /` · `GET /{app_id}` | The tenant's applications and their access, or one record with its `ETag` |
| `PUT /{app_id}` | Grant access: `201` when new; `200` to grant again after `PENDING`, `EXPIRED` or `REVOKED` (needs `If-Match`). Body: `assignment_required`, `expires_at` |
| `PATCH /{app_id}` | `status` (`SUSPENDED`, `REVOKED`, or back to `ACTIVE` from `SUSPENDED`, with a `reason`), `assignment_required`, `expires_at` (`null` clears it). Needs `If-Match` |
| `GET /{app_id}/assignments` | Assigned members, oldest first (`active_only=false` includes revoked; keyset paging) |
| `PUT /{app_id}/assignments/{membership_id}` | Assign a member: `201` new, `200` re-assigned or already assigned (a no-op is not audited) |
| `DELETE /{app_id}/assignments/{membership_id}` | Revoke the assignment; the record is kept |

What happens to sessions, in the same transaction (DDD §9 revocation workflow):
- **Suspending or revoking access** is high-impact (authentication within 15 minutes). It ends the application's sessions and refresh tokens **in that tenant** and queues back-channel logout. Users' Central IAM SSO sessions, and the app in other tenants, are unaffected.
- **Turning on `assignment_required`** ends the sessions of members who have no active assignment.
- **Removing an assignment** ends that member's sessions of the application, if assignment is required.

Other rules:
- Access is granted only in `PROVISIONING` or `ACTIVE` tenants, never for a `RETIRED` application. An access record past its `expires_at` reads as `EXPIRED`.
- A `SERVICE` application has access only in its bound tenant: its `PENDING` record (created at registration) is granted with `PUT` and `If-Match`. Service memberships can't be assigned.
- Only `ACTIVE` memberships of the same tenant can be assigned; another tenant's membership is invisible (404).
- Records are never deleted; lifecycle is status (DDD §6). The acting admin is recorded as both grantor and approver: dual approval (FR-APP-006, "where configured") arrives with `admin_approvals`.

Example: enable Platform Insights for a tenant, for assigned users only.

```sh
curl -s -X PUT "http://localhost:8000/iam/api/v1/admin/tenants/$TENANT_ID/applications/$APP_ID" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"assignment_required": true}'

curl -s -X PUT \
  "http://localhost:8000/iam/api/v1/admin/tenants/$TENANT_ID/applications/$APP_ID/assignments/$MEMBERSHIP_ID" \
  -H "Authorization: Bearer $TOKEN"
```


## API catalog and grants (Sprint 1 step 7)

**API resources** are global (ADR-023): one registration per API, identified by its **audience**, the RFC 8707 resource indicator a client sends and the single `aud` of every access token for it. A tenant then **grants** an application the right to call a resource with chosen **scopes**. `PLATFORM_ADMIN` can write; every admin role can read (SDD §13.3).

| Method and path | Purpose |
|---|---|
| `POST /api-resources` | Register a resource with its scopes. `audience` is an `https://` URI (no query, fragment or wildcard) |
| `GET /api-resources` · `GET /api-resources/{id}` | List (filter `status`; keyset paging) or read, with scopes and `ETag` |
| `PATCH /api-resources/{id}` | Name, owner, `introspection_client_id` (a confidential app, ADR-031). Needs `If-Match` |
| `POST /api-resources/{id}/status` | `ACTIVE`, `DISABLED` or `RETIRED` (final). Needs `If-Match` |
| `POST /api-resources/{id}/scopes` · `PATCH …/scopes/{scope_id}` | Add a scope; change its description or status |
| `POST /tenants/{tenant_id}/grants` | Approve an app's use of a resource with scopes: `201` new, `200` when a revoked grant is approved again |
| `GET /tenants/{tenant_id}/grants` · `GET …/grants/{grant_id}` | List (filter `application_id`, `resource_id`) or read, with `ETag` |
| `PUT /tenants/{tenant_id}/grants/{grant_id}/scopes` | Replace the approved scope set; scopes left out are revoked. Needs `If-Match` |
| `POST /tenants/{tenant_id}/grants/{grant_id}/status` | `SUSPENDED`, `REVOKED`, or back to `APPROVED`. Needs `If-Match` |

Rules:
- **Audience and resource key never change**, because tokens and APIs depend on them. To move an API, register a new resource.
- OIDC protocol scopes (`openid`, `profile`, `email`, `offline_access`, …) can't be API scopes. Scope names follow `^[a-z0-9][a-z0-9:._-]*$`, for example `orders.read`.
- A grant needs **ACTIVE tenant access** for the application, an **ACTIVE resource** and **ACTIVE scopes**, in a `PROVISIONING` or `ACTIVE` tenant. Re-approving a suspended grant applies the same rules. Revoking a grant also revokes its scopes.
- Every grant shows **`effective`**: whether token issuance would accept it right now (tenant ACTIVE, grant APPROVED, application and resource ACTIVE, tenant access ACTIVE and unexpired), plus `not_effective_because`. Each scope shows its own `effective`.
- Removing a grant or scope needs no session sweep: token issuance and every refresh re-check grants (SDD §3.2), so new tokens stop immediately and issued ones expire within 5 minutes.
- Records are never deleted. The acting admin is recorded as approver (dual approval, FR-APP-006, arrives with `admin_approvals`).

Example: register the Platform Insights API and grant the UI two scopes in a tenant.

```sh
curl -s -X POST http://localhost:8000/iam/api/v1/admin/api-resources \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
    "resource_key": "platform-insights-api", "name": "Platform Insights API",
    "audience": "https://insights-api.example.com", "owner_reference": "insights-team",
    "scopes": [{"scope_value": "metrics.read"}, {"scope_value": "tenants.read"}]}'

curl -s -X POST "http://localhost:8000/iam/api/v1/admin/tenants/$TENANT_ID/grants" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"application_id\": \"$APP_ID\", \"resource_id\": \"$RESOURCE_ID\", \"scopes\": [\"metrics.read\", \"tenants.read\"]}"
```

## Audit search (Sprint 1 step 8)

`GET /iam/api/v1/admin/audit-events` searches the audit trail, newest first. Every admin role can use it, with the `audit.read` scope (SDD §13.3).

| Parameter | Meaning |
|---|---|
| `from`, `to` | Time window with a timezone offset; default the last 24 hours; at most **93 days** |
| `tenant_id`, `actor_principal_id`, `resource_id`, `correlation_id` | Exact match |
| `action`, `resource_type` | Exact match, for example `action=tenant.create`, `resource_type=application` |
| `outcome` | `SUCCESS`, `FAILURE` or `DENIED` |
| `limit`, `cursor` | Page size 1–100; pass `next_cursor` back with the same filters |

How it is protected (ADR-037):
- The API's database role still **cannot read audit tables**. The only read path is `central_iam.search_audit_events()`, which runs as the separate `central_iam_audit_reader` role with a fixed query.
- The function itself refuses any caller that isn't an **active platform administrator**, and enforces the window and page size, whatever code calls it.
- **Every search is audited** (`audit.search`, with the filters and result count), so reading the trail leaves a trail.
- Before/after state in events was allowlisted and redacted when written; secrets never appear.

Authentication events (`auth_events`) are not searchable yet; they will get a similar function.

## Platform administrators (Sprint 1 step 9)

`/iam/api/v1/admin/platform-admins` manages who holds `PLATFORM_ADMIN`, `SECURITY_ADMIN` or `AUDITOR` (ADR-029, SDD §13.3). Every change is high-impact (authentication within 15 minutes) and audited in the platform tenant.

| Method and path | Who | Purpose |
|---|---|---|
| `GET /platform-admins` | every role | Assignments, newest first, with each person's display name, email and Entra `oid` (filter `status`, `principal_id`) |
| `POST /platform-admins` | `PLATFORM_ADMIN` | Propose a role: `PENDING` |
| `POST /platform-admins/{id}/approve` · `/reject` | `SECURITY_ADMIN` | Decide a proposal |
| `POST /platform-admins/{id}/revoke` | `SECURITY_ADMIN` | Revoke an active or pending assignment |

Rules:
- **Two people, always:** nobody can propose a role for themselves, and a proposal must be decided by someone who is neither its proposer nor its recipient. The database enforces this too.
- The recipient must be an ACTIVE human principal with an ACTIVE, unexpired **membership in the platform tenant**.
- **Revocation is immediate:** every admin request re-checks assignments online, so the revoked person's next request is refused.
- **No lockout:** revoking the last active holder of a role is refused; approve a replacement first. Concurrent revocations are serialized, so two security admins revoking each other leaves one.
- A proposal can carry `expires_at`; one that has expired can't be approved, and an expired assignment reads `EXPIRED`.

Adding a second administrator (each step by a different person where required):

```sh
# 1. PLATFORM_ADMIN: add the person to the platform tenant by their Entra object ID.
curl -s -X POST "http://localhost:8000/iam/api/v1/admin/tenants/$PLATFORM_TENANT_ID/memberships" \
  -H "Authorization: Bearer $PA_TOKEN" -H 'Content-Type: application/json' \
  -d '{"oid": "<their Entra object ID>", "display_name": "Second Admin"}'

# 2. PLATFORM_ADMIN: propose the role (use the principal_id from step 1).
curl -s -X POST http://localhost:8000/iam/api/v1/admin/platform-admins \
  -H "Authorization: Bearer $PA_TOKEN" -H 'Content-Type: application/json' \
  -d '{"principal_id": "<principal_id>", "admin_role": "SECURITY_ADMIN", "reason": "on-call rotation"}'

# 3. A different SECURITY_ADMIN: approve it.
curl -s -X POST "http://localhost:8000/iam/api/v1/admin/platform-admins/$ASSIGNMENT_ID/approve" \
  -H "Authorization: Bearer $SA_TOKEN" -H 'Content-Type: application/json' -d '{"reason": "approved"}'
```

## Signing keys (Sprint 1 step 10)

Central IAM signs tokens with RS256 keys whose **private half stays in Azure Key Vault** as a non-exportable HSM key. PostgreSQL holds only the versioned key reference and the public JWK (ADR-024, ADR-039). `/iam/api/v1/admin/signing-keys` manages the lifecycle: `SECURITY_ADMIN` writes (high-impact), `SECURITY_ADMIN` and `AUDITOR` read. Every transition is audited and recorded in the append-only `key_rotation_events`.

| Method and path | Effect |
|---|---|
| `POST /signing-keys` | Register a Key Vault key version: `key_reference` `akv-key:<vault>/<key>/<version>` + **public** JWK (RSA ≥ 3072, RS256, with `kid`). `GENERATED`, not trusted yet |
| `POST /signing-keys/{id}/publish` | `PUBLISHED`: in `/iam/jwks`, trusted for verification |
| `POST /signing-keys/{id}/activate` | `ACTIVE`: the signing key, **at least 24 h after publishing**. The previous active key becomes `RETIRING` in the same transaction |
| `POST /signing-keys/{id}/retire` | Abandon an unused key, or retire a `RETIRING` key **after 24 h of overlap**. The active key can't be retired |
| `POST /signing-keys/{id}/compromise` | `COMPROMISED`: untrusted and out of JWKS at once; `"revoke_sessions": true` also ends every SSO session in every tenant |
| `GET /iam/jwks` (public) | Published, active and retiring keys; `Cache-Control: public, max-age=300` |

Planned rotation (every 90 days):
1. Create a new key version in Key Vault (`az keyvault key rotate`, or `create --kty RSA-HSM --size 3072`); register its `akv-key:` reference and public JWK; **publish** it.
2. After at least 24 hours, **activate** it. The old key moves to `RETIRING` and still verifies the tokens it signed.
3. After at least 24 more hours, **retire** the old key.

Keep a **published standby key** at all times: if the active key is compromised, signing stops immediately, and only a key published 24 hours earlier can take over without waiting. After a compromise, other API processes stop trusting the key within their 5-minute cache; the residual exposure is that cache age plus the access-token lifetime (ADR-024).

Creating key versions in Key Vault from the API arrives with the Key Vault client (Sprint 2). The local dev signer (`dev-local:` keys, ADR-035) is unchanged; such keys appear in JWKS only when `ENVIRONMENT=local` and can't be registered through this API.

## Sessions (Sprint 1 step 11)

`/iam/api/v1/admin/tenants/{tenant_id}/sessions` searches and revokes users' Central IAM SSO sessions in a tenant (SDD §13.3: `SECURITY_ADMIN` revokes, high-impact; `SECURITY_ADMIN` and `AUDITOR` read). Requests run in the tenant's RLS scope.

| Method and path | Purpose |
|---|---|
| `GET /sessions` | SSO sessions, newest first, with the person (display name, email), assurance level, expiry and the applications signed in under each. Filters `principal_id`, `status` (`ACTIVE`, `REVOKED`, `EXPIRED`); keyset paging |
| `POST /sessions/revoke` | Exactly one of: `{"sso_session_id": …}` (one session), `{"principal_id": …}` (everything of one person), `{"all_sessions": true}` (the whole tenant). Needs a `reason` |

Revocation uses the shared workflow (DDD §9) in one transaction: the SSO sessions, their application sessions, refresh-token families and tokens are revoked, and back-channel logout is queued for applications that registered it. Refreshes stop at once; access tokens already issued expire within 5 minutes. Responses never include cookie digests or token material, and another tenant's sessions are invisible (404).

## Run with PostgreSQL and Redis

From the repository root:

```sh
docker-compose up --build
```

With Docker Compose V2, `docker compose` is an equivalent command.

The API is available at `http://localhost:8000/iam`. Interactive API
documentation is at `http://localhost:8000/iam/docs`; OpenAPI JSON is at
`http://localhost:8000/iam/openapi.json`. Compose enables these docs for local
development. They remain disabled by default unless `ENABLE_API_DOCS=true` is
explicitly set. PostgreSQL and Redis are available to the API on the private
Compose network and are not published to the host.

Check the health routes:

```sh
curl http://localhost:8000/iam/health/live
curl http://localhost:8000/iam/health/ready
```

## Database (DDD v3.0)

The DDL lives in `migrations/` as an ordered fresh-install baseline:

| Script | Contents |
|---|---|
| `000_roles.sql` | Cluster roles (all `NOLOGIN`): owner, migrator, runtime, worker, audit writer/reader, export worker, partition manager, tenant resolver |
| `001`–`008` | Schema, tables, constraints, indexes, event partitions through Dec 2027 |
| `009_constraints_and_rls.sql` | Actor FKs, metadata and integrity triggers, forced tenant RLS |
| `010_functions_and_grants.sql` | Request context, audit/auth event functions, pre-tenant lookups, all grants |
| `011_idp_client_credentials.sql` | Customer-owned Entra apps (ADR-036). First forward script |
| `012_credential_limit_lock.sql` | Credential trigger locks the application exclusively, so the two-active limit holds under concurrency |
| `013_audit_search.sql` | `search_audit_events()`: the admin API's only read path to audit events (ADR-037). **Needs a DBA-level connection** (it grants role membership); `apply_ddl.sh` already uses one |
| `014_key_vault_references.sql` | Azure Key Vault reference formats (ADR-039): `akv:` for IdP secrets, `akv-key:` (or `dev-local:`) for signing keys. Refuses to run while any `vault:` reference remains |

The API connects as `central_iam_runtime`: no owner, superuser or
`BYPASSRLS` rights, and no direct access to audit tables. Never point the API
at the `postgres` superuser, because that bypasses RLS.

First-time local setup (the schema is not applied automatically):

```sh
export POSTGRES_SUPERUSER_PASSWORD=choose-a-local-password
export RUNTIME_DB_PASSWORD=choose-another-local-password

docker-compose up -d postgres redis
iam_api/scripts/apply_ddl.sh          # applies 000-010, enables the runtime login
iam_api/scripts/verify_ddl.sh         # security/integrity checks (rolled back)
docker-compose up -d --build iam-api
```

To check DDL changes without touching your local data, run
`iam_api/scripts/verify_ddl.sh --fresh`. It applies everything to a
throwaway `postgres:15` container, runs the checks and removes the container.

`apply_ddl.sh` is incremental: it uses `python -m app.ops.migrate`, which records
each script's SHA-256 in `central_iam.schema_migrations`, skips what is already
applied, and refuses edited or out-of-order scripts. To start over, reset the
local volume: `docker-compose down -v`. A volume created by an earlier version of
`docker-compose.yaml`, where `central_iam_owner` was the superuser, must be
reset this way before applying the new DDL.

Do not use this Compose configuration or its credentials outside local
development.