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

# Give the local ACCEL-PPP process a dedicated strong secret by updating
# only FreeRADIUS' existing IPv4 localhost client (not the NAS SQL table).
if [[ -z "${RMP_ACCEL_RADIUS_SECRET:-}" ]]; then
  RMP_ACCEL_RADIUS_SECRET="$(openssl rand -hex 32)"
fi
if [[ ! "$RMP_ACCEL_RADIUS_SECRET" =~ ^[A-Za-z0-9._-]{16,128}$ || "$RMP_ACCEL_RADIUS_SECRET" == "testing123" ]]; then
  echo "RMP_ACCEL_RADIUS_SECRET يجب أن يكون سراً قوياً من 16 إلى 128 محرفاً." >&2
  exit 1
fi
CLIENTS_FILE="/etc/freeradius/3.0/clients.conf"
if [[ ! -f "$CLIENTS_FILE" ]]; then
  echo "ملف clients.conf غير موجود؛ تعذر إعداد عميل RADIUS المحلي لـ ACCEL-PPP." >&2
  exit 1
fi
RMP_ACCEL_RADIUS_SECRET="$RMP_ACCEL_RADIUS_SECRET" python3 - "$CLIENTS_FILE" "$ENV_FILE" <<'PY'
import os, re, sys, tempfile
from pathlib import Path
path, env_path = Path(sys.argv[1]), Path(sys.argv[2])
text = path.read_text(encoding="utf-8")
match = re.search(r"(?m)^([ \t]*)client[ \t]+localhost[ \t]*\{", text)
if not match:
    raise SystemExit("لم يتم العثور على client localhost في clients.conf؛ لم يتم تعديل إعدادات RADIUS.")
start = match.start()
open_brace = text.find("{", match.start())
depth = 0
end = None
for pos in range(open_brace, len(text)):
    if text[pos] == "{": depth += 1
    elif text[pos] == "}":
        depth -= 1
        if depth == 0:
            end = pos + 1
            break
if end is None:
    raise SystemExit("كتلة client localhost غير مكتملة.")
block = text[start:end]
secret = os.environ["RMP_ACCEL_RADIUS_SECRET"]
if re.search(r"(?m)^([ \t]*)secret[ \t]*=", block):
    block = re.sub(r"(?m)^([ \t]*)secret[ \t]*=.*$", lambda m: m.group(1) + "secret = " + secret, block, count=1)
else:
    block = block[:-1] + "    secret = " + secret + "\n}"
updated = text[:start] + block + text[end:]
stat = path.stat()
mode = stat.st_mode & 0o777
fd, temp = tempfile.mkstemp(prefix=".clients.conf.", dir=str(path.parent), text=True)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(updated)
        stream.flush()
        os.fsync(stream.fileno())
    os.chown(temp, stat.st_uid, stat.st_gid)
    os.chmod(temp, mode)
    os.replace(temp, path)
finally:
    if os.path.exists(temp): os.unlink(temp)
env_text = env_path.read_text(encoding="utf-8")
if not re.search(r"(?m)^RMP_ACCEL_RADIUS_SECRET=", env_text):
    with env_path.open("a", encoding="utf-8") as stream:
        stream.write("RMP_ACCEL_RADIUS_SECRET=" + secret + "\n")
PY
chmod 600 "$ENV_FILE"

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
if ! systemctl restart freeradius; then
  echo "تعذر إعادة تشغيل FreeRADIUS بعد التحقق من الإعدادات؛ تفاصيل systemd:" >&2
  systemctl --no-pager --full status freeradius.service >&2 || true
  journalctl -u freeradius.service -n 80 --no-pager >&2 || true
  exit 1
fi
echo "FreeRADIUS SQL configuration validated and service restarted."
