#!/usr/bin/env bash
# Local quality gate (Blueprint §20 Sprint 0). There is no CI yet; this script
# is the gate, and a future pipeline should run exactly this.
#
# Usage:  iam_api/scripts/check.sh           # everything (needs Docker)
#         iam_api/scripts/check.sh --fast    # lint, types, unit tests only
set -euo pipefail

cd "$(dirname "$0")/.."
fast=false
[[ "${1:-}" == "--fast" ]] && fast=true

GITLEAKS_IMAGE="ghcr.io/gitleaks/gitleaks:v8.18.4"

step() { printf '\n\033[1m==> %s\033[0m\n' "$1"; }

step "Dependencies are locked and in sync"
uv sync --locked --quiet

step "Lint (ruff)"
uv run ruff check .

step "Format (ruff format)"
uv run ruff format --check .

step "Types (mypy --strict)"
uv run mypy

if $fast; then
  step "Unit tests"
  uv run pytest -m "not integration" -q
  printf '\nFast checks passed (integration, DDL, audit and secret scan skipped).\n'
  exit 0
fi

step "Tests with coverage (unit + integration against PostgreSQL 15 / Redis containers)"
uv run pytest --cov --cov-report=term-missing:skip-covered -q

step "DDL security checks (fresh PostgreSQL container)"
scripts/verify_ddl.sh --fresh | tail -n 1

step "Dependency vulnerabilities (pip-audit)"
uv run pip-audit --progress-spinner off --skip-editable

step "Secret scan (gitleaks)"
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks dir --no-banner --redact --config .gitleaks.toml .
else
  docker run --rm -v "$PWD:/repo:ro" "$GITLEAKS_IMAGE" detect --no-git --no-banner --redact --config /repo/.gitleaks.toml --source /repo
fi

printf '\nAll quality gates passed.\n'
