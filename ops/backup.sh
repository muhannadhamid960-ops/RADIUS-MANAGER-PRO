#!/usr/bin/env bash
set -Eeuo pipefail
ENV_FILE="/etc/radius-manager-pro.env"
BACKUP_DIR="/var/backups/radius-manager-pro"
if [[ ! -r "$ENV_FILE" ]]; then echo "Missing $ENV_FILE" >&2; exit 1; fi
set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

APP_PASS="$(python3 -c 'import os; from urllib.parse import urlparse; print(urlparse(os.environ["DATABASE_URL"]).password or "")')"
RADIUS_PASS="$(python3 -c 'import os; from urllib.parse import urlparse; print(urlparse(os.environ["RADIUS_DATABASE_URL"]).password or "")')"
install -d -m 700 "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
chmod 700 "$TMP"

cat > "$TMP/app.cnf" <<EOF
[client]
user=rmp_app
password=$APP_PASS
host=127.0.0.1
EOF
cat > "$TMP/radius.cnf" <<EOF
[client]
user=radius_svc
password=$RADIUS_PASS
host=127.0.0.1
EOF
chmod 600 "$TMP/"*.cnf

mariadb-dump --defaults-extra-file="$TMP/app.cnf" --single-transaction --routines --triggers radius_manager | gzip -9 > "$TMP/radius-manager.sql.gz"
mariadb-dump --defaults-extra-file="$TMP/radius.cnf" --single-transaction --routines --triggers radius | gzip -9 > "$TMP/freeradius.sql.gz"
cp "$ENV_FILE" "$TMP/radius-manager-pro.env"
tar -C "$TMP" -czf "$BACKUP_DIR/rmp-$STAMP.tar.gz" radius-manager.sql.gz freeradius.sql.gz radius-manager-pro.env
chmod 600 "$BACKUP_DIR/rmp-$STAMP.tar.gz"
find "$BACKUP_DIR" -type f -name 'rmp-*.tar.gz' -mtime +14 -delete
echo "Backup created: $BACKUP_DIR/rmp-$STAMP.tar.gz"
