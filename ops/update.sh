#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR="/opt/radius-manager-pro"
LOG_FILE="/var/log/radius-manager-pro-update.log"
exec >>"$LOG_FILE" 2>&1
rm -f /run/radius-manager-pro-update/request
echo "===== RMP update started: $(date -Is) ====="

if [[ "${EUID}" -ne 0 ]]; then
  echo "Must run as root" >&2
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

if [[ -x /usr/local/sbin/radius-manager-pro-backup ]]; then
  /usr/local/sbin/radius-manager-pro-backup
fi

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

git -C "$APP_DIR" checkout -B main origin/main
git -C "$APP_DIR" reset --hard origin/main
"$APP_DIR/.venv/bin/pip" install --disable-pip-version-check -r "$APP_DIR/backend/requirements.txt"
PYTHONPATH="$APP_DIR/backend" "$APP_DIR/.venv/bin/alembic" -c "$APP_DIR/alembic.ini" upgrade head
nginx -t
systemctl restart radius-manager-pro
systemctl reload nginx
echo "===== RMP update completed: $(date -Is) ====="
