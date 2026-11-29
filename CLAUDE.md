# Central IAM — project rules

Multi-tenant OAuth 2.0 / OIDC authorization server (Python 3.12, FastAPI, PostgreSQL 15, Redis, Azure Key Vault), federating to Microsoft Entra ID, deployed on AKS.

## Layout
- `docs/`: canonical design. Authority order: BRD (scope) → SDD (behaviour/security) → DDD (database) → Blueprint (engineering, **only roadmap**) → ADR register `docs/05-…` (**only decision register**).
- `iam_api/`: the service (uv project). DDL in `iam_api/migrations/`, DB checks in `iam_api/tests/db/`, scripts in `iam_api/scripts/`.
- `docker-compose.yaml`: local Postgres/Redis/API.
- `archive/`: superseded. Never use it as a reference.

If code and docs disagree, stop and raise it. Fix both in the same change; never silently pick one. A new architecture decision needs an ADR.

## Tooling (overrides the python-pro skill where they differ)
- **uv only**: `uv add`, `uv add --dev`, `uv run …`, `uv lock`. Never Poetry, pip or `requirements.txt`.
- **Python 3.12**: mypy `python_version = "3.12"`, `--strict`.
- **Ruff for lint and format** (`ruff check`, `ruff format`). No black, no isort.
- **pytest**; integration tests use real PostgreSQL/Redis in Docker. Coverage ≥ 90% overall. Every authorization, token, session and tenant-context code path must have negative tests (wrong tenant, expired, replayed, revoked, wrong audience).
- Docstrings (Google style) on public APIs. Don't add them to private helpers or tests.
- **Async I/O**: FastAPI endpoints are `async`; PostgreSQL via psycopg 3 `AsyncConnectionPool`; Redis via `redis.asyncio`. No blocking I/O on the event loop.
- No CI yet. Everything runs locally, and the local quality-gate command must pass before work is considered done.

## Database rules
- The app connects **only as `central_iam_runtime`**, never as the owner or a superuser (that bypasses RLS).
- Tenant-scoped work: open a transaction → `SELECT central_iam.set_request_context(tenant_id, actor_id)` → queries → commit. Never set `app.*` GUCs from request input; never reuse context outside the transaction.
- Before the tenant is known, use only the `central_iam.resolve_*` functions.
- Audit and auth events go only through `central_iam.record_audit_event()` / `record_auth_event()`, in the same transaction as the change.
- Parameterized SQL only. No string-built SQL from input.
- DDL: scripts `000`–`010` are the fresh-install baseline. Once any shared environment holds data, changes are new forward scripts (`011_…`); never edit an applied script. After any DDL change run `iam_api/scripts/verify_ddl.sh --fresh` and keep `tests/db/security_checks.sql` in step.

## Security rules (see ADR-016…034)
- External identity = tenant-specific Entra issuer + `oid`. Never look users up by `sub`, email or UPN.
- PKCE `S256` for every authorization-code client; exact redirect-URI match; `state` and `nonce` required.
- Access tokens: RS256, header `typ: at+jwt`, single string `aud`, signed only at `/iam/token` via Azure Key Vault (ADR-039). Never accept an ID token as an access token.
- Refresh tokens and codes: store only digests; rotate on use; one active refresh token per family.
- Never log or persist raw tokens, codes, cookies, client secrets, assertions, PKCE verifiers or private keys.
- Browser-supplied tenant IDs are routing hints only, never authority.
- Secrets come from configuration/Azure Key Vault, never from source code. Key Vault access uses Workload Identity outside local; never a stored credential.

## Review
Use the `iam-review` skill for any change to auth, tokens, sessions, tenant context, admin APIs or DDL.

## Commands
```sh
iam_api/scripts/apply_ddl.sh          # fresh local DB (needs RUNTIME_DB_PASSWORD)
iam_api/scripts/verify_ddl.sh --fresh # DB security checks in a throwaway container
iam_api/scripts/check.sh              # full local quality gate (must pass before work is done)
iam_api/scripts/check.sh --fast       # lint + types + unit tests
cd iam_api && uv run pytest           # all tests (integration needs Docker)
```

## Code conventions
- App entry point: `uvicorn app.main:create_app --factory`. No module-level app; settings come from `get_settings()` or are injected in tests.
- SQL runs only through `Database.tenant_transaction(tenant_id, actor_id)` or `Database.platform_transaction(actor_id)`. Never take a raw pool connection in application code.
- Expected client errors raise `ApiError(status, CODE, detail)`. Responses are problem+json with a stable `code`, and never echo input or exception text.
- Log with `logging.getLogger(__name__)` and structured `extra={...}`. The JSON formatter redacts sensitive keys and token-like values, but don't rely on it: never pass credentials to a logger.
