#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# The production updater must preserve the working tree and only fast-forward main.
if grep -Fq 'reset --hard' "$ROOT_DIR/ops/update.sh"; then
  echo "Updater must not use destructive reset --hard" >&2
  exit 1
fi
grep -Fq 'git -C "$APP_DIR" merge --ff-only origin/main' "$ROOT_DIR/ops/update.sh"
grep -Fq 'CURRENT_BRANCH' "$ROOT_DIR/ops/update.sh"

run_updater() {
  env RMP_APP_DIR="$TMP_DIR/app" \
    RMP_ENV_FILE="$TMP_DIR/production.env" \
    RMP_UPDATE_LOG_FILE="$TMP_DIR/update.log" \
    bash "$ROOT_DIR/ops/update.sh"
}

mkdir -p "$TMP_DIR/app"

# A missing production env file must stop the updater before Git or Alembic.
if run_updater; then
  echo "Updater unexpectedly accepted a missing environment file" >&2
  exit 1
fi
grep -q "Production environment file missing or unreadable" "$TMP_DIR/update.log"

# A readable, root-owned env file without DATABASE_URL must also be rejected.
: > "$TMP_DIR/update.log"
printf 'ADMIN_USERNAME=admin\n' > "$TMP_DIR/production.env"
chmod 600 "$TMP_DIR/production.env"
if run_updater; then
  echo "Updater unexpectedly accepted an environment without DATABASE_URL" >&2
  exit 1
fi
grep -q "DATABASE_URL is missing" "$TMP_DIR/update.log"

echo "Updater production environment guard tests passed."
