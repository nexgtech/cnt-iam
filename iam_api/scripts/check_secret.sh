#!/usr/bin/env bash
# Check that a secret reference resolves, locally (ADR-039). Prints version and
# expiry, never the value.
#
#   az login                                   # once, as a user with "Key Vault Secrets User"
#   KEY_VAULT_NAMES=kv-ciam-dev iam_api/scripts/check_secret.sh akv:kv-ciam-dev/tenant-nexgtech-entra
#   iam_api/scripts/check_secret.sh env:NEXGTECH_ENTRA_SECRET   # local env: references too
#
# Reads KEY_VAULT_NAMES (and any env: variables) from the shell or the repo's .env.
# The database and Redis settings below are placeholders: this tool connects to neither.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 1 ]]; then
  echo "usage: $0 akv:<vault>/<secret> | env:<VAR>" >&2
  exit 2
fi
if [[ -f "$here/../.env" ]]; then
  set -a; source "$here/../.env"; set +a
fi
cd "$here"
ENVIRONMENT=local \
POSTGRES_HOST=127.0.0.1 POSTGRES_PASSWORD=unused-by-this-tool POSTGRES_SSLMODE=disable \
REDIS_URL=redis://127.0.0.1:6379/0 IAM_ISSUER=http://localhost:8000/iam \
  uv run --quiet python -m app.ops.check_secret "$1"
