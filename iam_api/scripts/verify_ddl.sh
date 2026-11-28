#!/usr/bin/env bash
# Run the database security and integrity checks (tests/db/security_checks.sql)
# against a database where migrations/000-010 have been applied. The checks run
# in a single transaction that is rolled back, so the database is unchanged.
#
# Modes:
#   iam_api/scripts/verify_ddl.sh            # against the local Compose database
#   iam_api/scripts/verify_ddl.sh --fresh    # throwaway postgres:15 container: apply DDL, verify, remove
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo_root="$(cd "$here/.." && pwd)"
superuser="${POSTGRES_SUPERUSER:-postgres}"
db="${POSTGRES_DB:-central_iam}"
checks="$here/tests/db/security_checks.sql"

run_checks() {
  # NOTICE lines carry PASS results; any FAIL raises an error and a non-zero exit.
  "$@" -v ON_ERROR_STOP=1 -q -o /dev/null -U "$superuser" -d "$db" <"$checks" 2>&1 \
    | sed -E 's/^psql:<stdin>:[0-9]+: //; s/^NOTICE:  //'
  return "${PIPESTATUS[0]}"
}

if [[ "${1:-}" == "--fresh" ]]; then
  name="central-iam-ddl-verify-$$"
  trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
  docker run -d --name "$name" -e POSTGRES_PASSWORD=verify -e POSTGRES_DB="$db" postgres:15-alpine >/dev/null
  for _ in $(seq 1 60); do
    docker exec "$name" psql -U "$superuser" -d "$db" -tAc 'SELECT 1' >/dev/null 2>&1 && break
    sleep 1
  done
  for f in "$here"/migrations/[0-9][0-9][0-9]_*.sql; do
    echo "Applying $(basename "$f")"
    docker exec -i "$name" psql -v ON_ERROR_STOP=1 -q -o /dev/null -U "$superuser" -d "$db" <"$f"
  done
  run_checks docker exec -i "$name" psql
else
  if [[ -n "${COMPOSE:-}" ]]; then
    read -r -a compose <<<"$COMPOSE"
  elif command -v docker-compose >/dev/null 2>&1; then
    compose=(docker-compose)
  else
    compose=(docker compose)
  fi
  run_checks "${compose[@]}" -f "$repo_root/docker-compose.yaml" exec -T postgres psql
fi
