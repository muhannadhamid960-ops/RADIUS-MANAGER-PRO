#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR="${RMP_APP_DIR:-/opt/radius-manager-pro}"
ENV_FILE="${RMP_ENV_FILE:-/etc/radius-manager-pro.env}"
LOG_FILE="${RMP_UPDATE_LOG_FILE:-/var/log/radius-manager-pro-update.log}"
exec >>"$LOG_FILE" 2>&1
rm -f /run/radius-manager-pro-update/request
echo "===== RMP update started: $(date -Is) ====="

if [[ "${EUID}" -ne 0 ]]; then
  echo "Must run as root" >&2
  exit 1
fi

# Load the same production database configuration used by the API service.
# Refuse to continue rather than letting Alembic fall back to SQLite in alembic.ini.
if [[ ! -f "$ENV_FILE" || ! -r "$ENV_FILE" ]]; then
  echo "Production environment file missing or unreadable: $ENV_FILE" >&2
  exit 1
fi
if [[ "$(stat -c '%u' "$ENV_FILE")" != "0" ]]; then
  echo "Production environment file must be owned by root: $ENV_FILE" >&2
  exit 1
fi
ENV_MODE="$(stat -c '%a' "$ENV_FILE")"
if (( (8#$ENV_MODE & 077) != 0 )); then
  echo "Production environment file permissions are too broad; run chmod 600 $ENV_FILE" >&2
  exit 1
fi
set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a
if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "DATABASE_URL is missing from $ENV_FILE; refusing to run database migrations." >&2
  exit 1
fi

if [[ ! -d "$APP_DIR/.git" ]]; then
  echo "Git metadata missing from $APP_DIR; automatic updates are unavailable." >&2
  exit 1
fi
REMOTE="$(git -C "$APP_DIR" remote get-url origin)"
if [[ "$REMOTE" != "https://github.com/muhannadhamid960-ops/RADIUS-MANAGER-PRO.git" && "$REMOTE" != "git@github.com:muhannadhamid960-ops/RADIUS-MANAGER-PRO.git" ]]; then
  echo "Unexpected Git remote; refusing to update: $REMOTE" >&2
  exit 1
fi
exec 9>/run/lock/radius-manager-pro-update.lock
flock -n 9 || { echo "An update is already running"; exit 1; }

# Backups are intentionally not created by the updater; the operator requested direct updates.

git -C "$APP_DIR" fetch --prune origin main

# Never discard tracked local edits or unpublished local commits during an automatic update.
if ! git -C "$APP_DIR" diff --quiet || ! git -C "$APP_DIR" diff --cached --quiet; then
  echo "Tracked local changes detected; refusing to reset the production working tree." >&2
  exit 1
fi
if [[ "$(git -C "$APP_DIR" rev-list --count origin/main..HEAD)" -gt 0 ]]; then
  echo "Local commits are ahead of origin/main; refusing to discard them." >&2
  exit 1
fi

CURRENT_BRANCH="$(git -C "$APP_DIR" branch --show-current)"
if [[ "$CURRENT_BRANCH" != "main" ]]; then
  echo "Expected the production checkout to be on main; found '$CURRENT_BRANCH'. Refusing to switch or overwrite branches." >&2
  exit 1
fi
# Advance only when Git can perform a clean fast-forward; never rewrite the working tree or branch history.
git -C "$APP_DIR" merge --ff-only origin/main

# Retire only RMP-owned VPN services and controllers from older releases.
bash "$APP_DIR/ops/remove-vpn-module.sh"

"$APP_DIR/.venv/bin/pip" install --disable-pip-version-check -r "$APP_DIR/backend/requirements.txt"
PYTHONPATH="$APP_DIR/backend" "$APP_DIR/.venv/bin/alembic" -c "$APP_DIR/alembic.ini" upgrade head
nginx -t
systemctl restart radius-manager-pro
systemctl reload nginx
echo "===== RMP update completed: $(date -Is) ====="
