#!/usr/bin/env bash
set -Eeuo pipefail
ENV_FILE="${1:-/etc/radius-manager-pro.env}"
if [[ ! -f "$ENV_FILE" ]]; then echo "ملف الإعدادات غير موجود: $ENV_FILE" >&2; exit 1; fi

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

RADIUS_DB_NAME="${RADIUS_DB_NAME:-radius}"
RADIUS_DB_USER="${RADIUS_DB_USER:-radius_svc}"
if [[ -z "${RADIUS_DB_PASSWORD:-}" ]]; then
  RADIUS_DB_PASSWORD="$(openssl rand -hex 24)"
  {
    echo "RADIUS_DB_NAME=$RADIUS_DB_NAME"
    echo "RADIUS_DB_USER=$RADIUS_DB_USER"
    echo "RADIUS_DB_PASSWORD=$RADIUS_DB_PASSWORD"
  } >> "$ENV_FILE"
fi
if [[ -z "${RADIUS_DATABASE_URL:-}" ]]; then
  RADIUS_DATABASE_URL="mysql+pymysql://$RADIUS_DB_USER:$RADIUS_DB_PASSWORD@127.0.0.1:3306/$RADIUS_DB_NAME?charset=utf8mb4"
  echo "RADIUS_DATABASE_URL=$RADIUS_DATABASE_URL" >> "$ENV_FILE"
fi
if [[ -z "${RADIUS_FERNET_KEY:-}" ]]; then
  RADIUS_FERNET_KEY="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n')"
  echo "RADIUS_FERNET_KEY=$RADIUS_FERNET_KEY" >> "$ENV_FILE"
fi
chmod 600 "$ENV_FILE"

mysql <<SQL
CREATE DATABASE IF NOT EXISTS $RADIUS_DB_NAME CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '$RADIUS_DB_USER'@'localhost' IDENTIFIED BY '$RADIUS_DB_PASSWORD';
ALTER USER '$RADIUS_DB_USER'@'localhost' IDENTIFIED BY '$RADIUS_DB_PASSWORD';
GRANT SELECT, INSERT, UPDATE, DELETE ON $RADIUS_DB_NAME.* TO '$RADIUS_DB_USER'@'localhost';
CREATE USER IF NOT EXISTS '$RADIUS_DB_USER'@'127.0.0.1' IDENTIFIED BY '$RADIUS_DB_PASSWORD';
ALTER USER '$RADIUS_DB_USER'@'127.0.0.1' IDENTIFIED BY '$RADIUS_DB_PASSWORD';
GRANT SELECT, INSERT, UPDATE, DELETE ON $RADIUS_DB_NAME.* TO '$RADIUS_DB_USER'@'127.0.0.1';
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
  -e 's/^[[:space:]]*#?[[:space:]]*dialect[[:space:]]*=.*/\tdialect = "mysql"/' \
  -e 's/^[[:space:]]*#?[[:space:]]*server[[:space:]]*=.*/\tserver = "localhost"/' \
  -e 's/^[[:space:]]*#?[[:space:]]*port[[:space:]]*=.*/\tport = 3306/' \
  -e "s|^[[:space:]]*#?[[:space:]]*login[[:space:]]*=.*|\tlogin = \"$RADIUS_DB_USER\"|" \
  -e "s|^[[:space:]]*#?[[:space:]]*password[[:space:]]*=.*|\tpassword = \"$RADIUS_DB_PASSWORD\"|" \
  -e 's/^[[:space:]]*#?[[:space:]]*read_clients[[:space:]]*=.*/\tread_clients = yes/' \
  -e "s|^[[:space:]]*#?[[:space:]]*radius_db[[:space:]]*=.*|\tradius_db = \"$RADIUS_DB_NAME\"|" "$MODULE"
sed -i -E 's/^[[:space:]]*#?[[:space:]]*driver[[:space:]]*=.*/\tdriver = "rlm_sql_mysql"/' "$MODULE"
sed -i '/^[[:space:]]*tls[[:space:]]*{/,/^[[:space:]]*}/d' "$MODULE"

ln -sfn ../mods-available/sql /etc/freeradius/3.0/mods-enabled/sql
for SITE in /etc/freeradius/3.0/sites-enabled/default /etc/freeradius/3.0/sites-enabled/inner-tunnel; do
  if [[ -f "$SITE" ]]; then
    sed -i -E 's/^([[:space:]]*)#[[:space:]]*sql([[:space:]]*)$/\1sql\2/' "$SITE"
    sed -i -E 's/^([[:space:]]*)-sql([[:space:]]*)$/\1sql\2/' "$SITE"
  fi
done

freeradius -XC
systemctl enable freeradius
systemctl restart freeradius
echo "FreeRADIUS SQL configuration validated and service restarted."
