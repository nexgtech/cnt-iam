#!/usr/bin/env bash
# Local platform bootstrap (ADR-029). Runs app.ops.bootstrap as central_iam_migrator.
#
# The migrator login is enabled only for this run, with a random one-time
# password, and disabled again on exit (success or failure). Other
# environments supply migrator credentials through their own secret management
# and run `python -m app.ops.bootstrap` as a Kubernetes Job.
#
# Usage:
#   iam_api/scripts/bootstrap.sh --entra-tenant-id <tid> --admin <oid>[:ROLES][:Name] [--admin ...]
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo_root="$(cd "$here/.." && pwd)"
if [[ -f "$repo_root/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$repo_root/.env"
  set +a
fi

if command -v docker-compose >/dev/null 2>&1; then
  compose=(docker-compose -f "$repo_root/docker-compose.yaml")
else
  compose=(docker compose -f "$repo_root/docker-compose.yaml")
fi
psql_super=("${compose[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -q -U postgres -d central_iam)

one_time_password="$(openssl rand -hex 24)"
disable_login() {
  printf 'ALTER ROLE central_iam_migrator NOLOGIN PASSWORD NULL;\n' | "${psql_super[@]}" -o /dev/null || \
    echo "WARNING: could not disable the central_iam_migrator login; disable it manually." >&2
}
trap disable_login EXIT
printf "ALTER ROLE central_iam_migrator LOGIN PASSWORD :'pw';\n" \
  | "${psql_super[@]}" -v pw="$one_time_password" -o /dev/null

export ENVIRONMENT=local
export POSTGRES_HOST="${POSTGRES_HOST:-127.0.0.1}"
export POSTGRES_PORT="${POSTGRES_PORT:-5432}"
export POSTGRES_SSLMODE=disable
export BOOTSTRAP_DB_PASSWORD="$one_time_password"
export BOOTSTRAP_RELEASE="local-$(git -C "$repo_root" rev-parse --short HEAD 2>/dev/null || echo unversioned)"

cd "$here"
uv run --quiet python -m app.ops.bootstrap "$@"
