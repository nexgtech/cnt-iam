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

## Customer-owned Entra apps and client secrets (ADR-036)

When a client provides its own Entra app registration (client ID + client secret), configure the tenant's identity provider as a customer app. Central IAM stores **only a Vault reference**, never the secret:

```json
POST /iam/api/v1/admin/tenants/{tenant_id}/identity-providers
{
  "provider_name": "Acme Entra",
  "entra_tenant_id": "<client's directory ID>",
  "app_ownership": "CUSTOMER_APP",
  "entra_client_id": "<client's application (client) ID>",
  "client_auth_method": "CLIENT_SECRET",
  "client_secret_reference": "vault:kv/central-iam/tenants/acme/entra"
}
```

**The Vault secret at that path has two fields, always updated together:**

```json
{ "client_secret": "<value from Entra>", "expires_at": "2027-03-01T00:00:00Z" }
```

**Rotation runbook (administrator):**
1. In the client's Entra app registration, create a **new** secret. Keep the old one for now.
2. In Vault, overwrite `client_secret` and `expires_at` at the same path.
3. Wait at least 10 minutes, so Central IAM's cache refreshes.
4. Delete the **old** secret in Entra.

No change in Central IAM is needed and there is no downtime. From Sprint 2, Central IAM reads the expiry from Vault, health-checks the credential daily against Entra and alerts before it expires. `GET /iam/api/v1/admin/identity-provider-credentials/attention` lists every tenant whose credential needs action.

Locally (no Vault yet), `client_secret_reference` may be `env:SOME_VARIABLE`, with the value in your `.env`. That form is refused outside local.

## Admin API (local)

Admin endpoints live under `/iam/api/v1/admin`. Each one needs a Central IAM access token for the admin audience, MFA-level assurance, and an active platform-admin assignment, which is re-checked against the database on every request (ADR-029). Until the token service exists, use the **local-only dev signer** (ADR-035):

```sh
iam_api/scripts/dev_token.sh keygen                        # once: dev key, public half registered
TOKEN=$(iam_api/scripts/dev_token.sh mint --sub <principal-uuid>)
curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/iam/api/v1/admin/me
```

`mint` options: `--scope`, `--acr` (`mfa` by default), `--auth-age` (seconds since authentication; high-impact operations need ≤ 900), `--lifetime` (≤ 900) and `--tenant` (defaults to the platform tenant). The principal must already be a platform admin; the bootstrap job creates the first one. The private key stays in git-ignored `iam_api/.dev-keys/`. The tool refuses to run outside `ENVIRONMENT=local`, and the service ignores `dev-local:` keys anywhere else.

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