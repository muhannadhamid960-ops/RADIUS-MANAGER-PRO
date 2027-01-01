#!/usr/bin/env bash
set -Eeuo pipefail
ENV_FILE="\${1:-/etc/radius-manager-pro.env}"
if [[ ! -f "$ENV_FILE" ]]; then echo "ملف الإعدادات غير موجود: $ENV_FILE" >&2; exit 1; fi
set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

RADIUS_DB_NAME="\${RADIUS_DB_NAME:-radius}"
RADIUS_DB_USER="\${RADIUS_DB_USER:-radius_svc}"
if [[ -z "\${RADIUS_DB_PASSWORD:-}" ]]; then
  RADIUS_DB_PASSWORD="$(openssl rand -hex 24)"
  {
    echo "RADIUS_DB_NAME=$RADIUS_DB_NAME"
    echo "RADIUS_DB_USER=$RADIUS_DB_USER"
    echo "RADIUS_DB_PASSWORD=$RADIUS_DB_PASSWORD"
  } >> "$ENV_FILE"
  chmod 600 "$ENV_FILE"
fi

mysql <<SQL
CREATE DATABASE IF NOT EXISTS $RADIUS_DB_NAME CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '$RADIUS_DB_USER'@'localhost' IDENTIFIED BY '$RADIUS_DB_PASSWORD';
ALTER USER '$RADIUS_DB_USER'@'localhost' IDENTIFIED BY '$RADIUS_DB_PASSWORD';
GRANT SELECT, INSERT, UPDATE, DELETE ON $RADIUS_DB_NAME.* TO '$RADIUS_DB_USER'@'localhost';
FLUSH PRIVILEGES;
SQL

SCHEMA="/etc/freeradius/3.0/mods-config/sql/main/mysql/schema.sql"
if [[ ! -f "$SCHEMA" ]]; then
  echo "لم يتم العثور على مخطط FreeRADIUS الرسمي في $SCHEMA" >&2
  exit 1
fi
if ! mysql "$RADIUS_DB_NAME" -Nse "SHOW TABLES LIKE 'radcheck'" | grep -q radcheck; then
  mysql "$RADIUS_DB_NAME" < "$SCHEMA"
fi

MODULE="/etc/freeradius/3.0/mods-available/sql"
if [[ ! -f "$MODULE" ]]; then echo "ملف وحدة SQL غير موجود: $MODULE" >&2; exit 1; fi
cp -an "$MODULE" "$MODULE.rmp-original" || true
sed -i -E \
  -e 's/^[[:space:]]*dialect[[:space:]]*=.*/	dialect = "mysql"/' \
  -e 's/^[[:space:]]*server[[:space:]]*=.*/	server = "localhost"/' \
  -e 's/^[[:space:]]*port[[:space:]]*=.*/	port = 3306/' \
  -e 's/^[[:space:]]*login[[:space:]]*=.*/	login = "radius_svc"/' \
  -e "s|^[[:space:]]*password[[:space:]]*=.*|	password = \"$RADIUS_DB_PASSWORD\"|" \
  -e 's/^[[:space:]]*radius_db[[:space:]]*=.*/	radius_db = "radius"/' "$MODULE"

ln -sfn ../mods-available/sql /etc/freeradius/3.0/mods-enabled/sql
for SITE in /etc/freeradius/3.0/sites-enabled/default /etc/freeradius/3.0/sites-enabled/inner-tunnel; do
  if [[ -f "$SITE" ]]; then
    sed -i -E 's/^([[:space:]]*)#[[:space:]]*sql([[:space:]]*)$/\1sql\2/' "$SITE"
  fi
done

freeradius -XC
systemctl enable freeradius
systemctl restart freeradius
echo "FreeRADIUS SQL configuration validated and service restarted."
