#!/usr/bin/env bash
set -Eeuo pipefail
ENV_FILE="/etc/radius-manager-pro.env"
APP_DIR="/opt/radius-manager-pro"
if [[ "${EUID}" -ne 0 ]]; then echo "Run with sudo." >&2; exit 1; fi
if [[ ! -f "$ENV_FILE" || ! -x "$APP_DIR/.venv/bin/python" ]]; then echo "RADIUS Manager Pro is not installed." >&2; exit 1; fi
NEW_PASSWORD="$(openssl rand -hex 16)"
NEW_HASH="$("$APP_DIR/.venv/bin/python" -c 'import sys; from pwdlib import PasswordHash; print(PasswordHash.recommended().hash(sys.argv[1]))' "$NEW_PASSWORD")"
if grep -q '^ADMIN_PASSWORD_HASH=' "$ENV_FILE"; then
  sed -i "s|^ADMIN_PASSWORD_HASH=.*|ADMIN_PASSWORD_HASH=$NEW_HASH|" "$ENV_FILE"
else
  echo "ADMIN_PASSWORD_HASH=$NEW_HASH" >> "$ENV_FILE"
fi
chmod 600 "$ENV_FILE"
systemctl restart radius-manager-pro
echo "Administrator password reset. Save this password now:"
echo "$NEW_PASSWORD"
