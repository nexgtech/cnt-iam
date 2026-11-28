#!/usr/bin/env bash
# Local-only dev signer for admin tokens. Reads ../.env, connects to the local
# Compose PostgreSQL (published on 127.0.0.1:5432) as central_iam_runtime.
#
#   iam_api/scripts/dev_token.sh keygen
#   TOKEN=$(iam_api/scripts/dev_token.sh mint --sub <principal-uuid>)
#   curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/iam/api/v1/admin/me
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
env_file="$here/../.env"
if [[ -f "$env_file" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$env_file"
  set +a
fi
if [[ -z "${RUNTIME_DB_PASSWORD:-}" ]]; then
  echo "RUNTIME_DB_PASSWORD must be set (in .env or the shell)." >&2
  exit 2
fi

export ENVIRONMENT=local
export POSTGRES_HOST="${POSTGRES_HOST:-127.0.0.1}"
export POSTGRES_PORT="${POSTGRES_PORT:-5432}"
export POSTGRES_USER=central_iam_runtime
export POSTGRES_PASSWORD="$RUNTIME_DB_PASSWORD"
export POSTGRES_SSLMODE=disable
export REDIS_URL="${REDIS_URL:-redis://127.0.0.1:6379/0}"  # unused by the tool
export IAM_ISSUER="${IAM_ISSUER:-http://localhost:8000/iam}"

cd "$here"
exec uv run --quiet python -m devtools.dev_token "$@"
