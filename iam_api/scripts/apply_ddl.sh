#!/usr/bin/env bash
# Apply the Central IAM DDL (migrations/000-010) to the local Compose PostgreSQL,
# then enable the local runtime login. Fresh databases only: the scripts are a
# baseline, not re-runnable migrations.
#
# Usage (from the repository root or iam_api/):
#   RUNTIME_DB_PASSWORD=... iam_api/scripts/apply_ddl.sh
#
# Environment:
#   RUNTIME_DB_PASSWORD   required; password for the local central_iam_runtime login
#   POSTGRES_SUPERUSER    default: postgres
#   POSTGRES_DB           default: central_iam
#   COMPOSE               default: docker-compose (falls back to "docker compose")
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo_root="$(cd "$here/.." && pwd)"
superuser="${POSTGRES_SUPERUSER:-postgres}"
db="${POSTGRES_DB:-central_iam}"

if [[ -z "${RUNTIME_DB_PASSWORD:-}" ]]; then
  echo "RUNTIME_DB_PASSWORD must be set (local development only)." >&2
  exit 2
fi

if [[ -n "${COMPOSE:-}" ]]; then
  read -r -a compose <<<"$COMPOSE"
elif command -v docker-compose >/dev/null 2>&1; then
  compose=(docker-compose)
else
  compose=(docker compose)
fi
compose+=(-f "$repo_root/docker-compose.yaml")

psql_cmd=("${compose[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -q -U "$superuser" -d "$db")

existing="$("${psql_cmd[@]}" -tAc "SELECT to_regnamespace('central_iam') IS NOT NULL")"
if [[ "$existing" == "t" ]]; then
  echo "Schema central_iam already exists in '$db'. Reset the local volume before re-applying:" >&2
  echo "  ${compose[*]} down -v && ${compose[*]} up -d postgres redis" >&2
  exit 1
fi

for f in "$here"/migrations/[0-9][0-9][0-9]_*.sql; do
  echo "Applying $(basename "$f")"
  "${psql_cmd[@]}" -o /dev/null <"$f"
done

# Local development only: let the API connect as the least-privilege runtime role.
# Other environments enable logins through their own secret management.
printf "ALTER ROLE central_iam_runtime LOGIN PASSWORD :'pw';\n" \
  | "${psql_cmd[@]}" -v pw="$RUNTIME_DB_PASSWORD" -o /dev/null

echo "DDL applied. The API should connect as central_iam_runtime."
