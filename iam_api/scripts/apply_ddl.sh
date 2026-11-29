#!/usr/bin/env bash
# Apply pending DDL scripts (migrations/NNN_*.sql) to the local Compose
# PostgreSQL with app.ops.migrate, then enable the local runtime login.
#
# Incremental and safe to re-run: already-applied scripts are skipped, and an
# edited applied script or an out-of-order new one stops the run.
#
# Usage (from the repository root or iam_api/):
#   iam_api/scripts/apply_ddl.sh
#
# Environment (normally from ../.env):
#   POSTGRES_SUPERUSER_PASSWORD  required; 000_roles.sql creates cluster roles
#   RUNTIME_DB_PASSWORD          required; password for the local central_iam_runtime login
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo_root="$(cd "$here/.." && pwd)"
if [[ -f "$repo_root/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$repo_root/.env"
  set +a
fi
for var in POSTGRES_SUPERUSER_PASSWORD RUNTIME_DB_PASSWORD; do
  if [[ -z "${!var:-}" ]]; then
    echo "$var must be set (in .env or the shell)." >&2
    exit 2
  fi
done

if [[ -n "${COMPOSE:-}" ]]; then
  read -r -a compose <<<"$COMPOSE"
elif command -v docker-compose >/dev/null 2>&1; then
  compose=(docker-compose)
else
  compose=(docker compose)
fi
compose+=(-f "$repo_root/docker-compose.yaml")

cd "$here"
ENVIRONMENT=local \
POSTGRES_HOST="${POSTGRES_HOST:-127.0.0.1}" \
POSTGRES_PORT="${POSTGRES_PORT:-5432}" \
POSTGRES_SSLMODE=disable \
MIGRATE_DB_USER=postgres \
MIGRATE_DB_PASSWORD="$POSTGRES_SUPERUSER_PASSWORD" \
  uv run --quiet python -m app.ops.migrate

# Local development only: let the API connect as the least-privilege runtime role.
# Other environments enable logins through their own secret management.
printf "ALTER ROLE central_iam_runtime LOGIN PASSWORD :'pw';\n" \
  | "${compose[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -q -U postgres -d central_iam \
      -v pw="$RUNTIME_DB_PASSWORD" -o /dev/null

echo "Database is up to date. The API connects as central_iam_runtime."
