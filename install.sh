#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR="/opt/radius-manager-pro"
ENV_FILE="/etc/radius-manager-pro.env"
DB_NAME="radius_manager"
DB_USER="rmp_app"

if [[ "${EUID}" -ne 0 ]]; then
  echo "يرجى تشغيل المثبت بصلاحية root: sudo bash install.sh" >&2
  exit 1
fi
. /etc/os-release
if [[ "${ID}" != "ubuntu" ]]; then echo "هذا المثبت مخصص لـ Ubuntu" >&2; exit 1; fi

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -f "$SOURCE_DIR/backend/app/main.py" || ! -f "$SOURCE_DIR/web/index.html" || ! -f "$SOURCE_DIR/ops/preflight.sh" ]]; then
  echo "شغّل المثبت من مجلد المشروع الكامل الذي يحتوي backend/ و web/ و ops/." >&2
  exit 1
fi
RMP_SOURCE_DIR="$SOURCE_DIR" bash "$SOURCE_DIR/ops/preflight.sh"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y git python3 python3-venv python3-pip mariadb-server nginx rsync openssl freeradius freeradius-mysql freeradius-utils
systemctl enable --now mariadb nginx

install -d -o root -g root "$APP_DIR"
if [[ "$SOURCE_DIR" != "$APP_DIR" ]]; then
  # Preserve server-local files (including operator backups) when installing from another directory.
  rsync -a --exclude ".venv/" "$SOURCE_DIR/" "$APP_DIR/"
fi
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --upgrade pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/backend/requirements.txt"

FIRST_INSTALL=0
if [[ ! -f "$ENV_FILE" ]]; then
  FIRST_INSTALL=1
  DB_PASS="$(openssl rand -hex 24)"
  ADMIN_PASS="$(openssl rand -hex 12)"
  JWT_SECRET="$(openssl rand -hex 32)"
  ADMIN_HASH="$("$APP_DIR/.venv/bin/python" -c 'import sys; from pwdlib import PasswordHash; print(PasswordHash.recommended().hash(sys.argv[1]))' "$ADMIN_PASS")"
  cat > "$ENV_FILE" <<EOF
DATABASE_URL=mysql+pymysql://$DB_USER:$DB_PASS@127.0.0.1:3306/$DB_NAME?charset=utf8mb4
ADMIN_USERNAME=admin
ADMIN_PASSWORD_HASH=$ADMIN_HASH
JWT_SECRET=$JWT_SECRET
APP_HOST=127.0.0.1
APP_PORT=8000
EOF
  chmod 600 "$ENV_FILE"
else
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
  DB_PASS="$("$APP_DIR/.venv/bin/python" -c 'import os; from urllib.parse import urlparse; print(urlparse(os.environ["DATABASE_URL"]).password or "")')"
  if [[ -z "${DB_PASS}" ]]; then echo "DATABASE_URL غير صالح داخل $ENV_FILE" >&2; exit 1; fi
  if [[ -z "${ADMIN_PASSWORD_HASH:-}" || -z "${JWT_SECRET:-}" ]]; then
    ADMIN_PASS="$(openssl rand -hex 12)"
    JWT_SECRET="${JWT_SECRET:-$(openssl rand -hex 32)}"
    ADMIN_USERNAME="${ADMIN_USERNAME:-admin}"
    ADMIN_HASH="$("$APP_DIR/.venv/bin/python" -c 'import sys; from pwdlib import PasswordHash; print(PasswordHash.recommended().hash(sys.argv[1]))' "$ADMIN_PASS")"
    {
      echo "ADMIN_USERNAME=$ADMIN_USERNAME"
      echo "ADMIN_PASSWORD_HASH=$ADMIN_HASH"
      echo "JWT_SECRET=$JWT_SECRET"
    } >> "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    FIRST_INSTALL=1
  fi
fi

mysql <<SQL
CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
ALTER USER '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a
"$APP_DIR/.venv/bin/alembic" -c "$APP_DIR/alembic.ini" upgrade head

bash "$APP_DIR/radius/setup.sh" "$ENV_FILE"

# Install restricted VPN managers during initial setup without starting VPN listeners.
for installer in install-wireguard-manager.sh install-remote-port-forward-manager.sh install-accel-ppp.sh; do
  path="$APP_DIR/ops/vpn/$installer"
  [[ -x "$path" ]] || { echo "Required VPN installer is missing: $path" >&2; exit 1; }
  bash "$path"
done

install -m 750 "$APP_DIR/ops/backup.sh" /usr/local/sbin/radius-manager-pro-backup
install -m 750 "$APP_DIR/ops/reset-admin-password.sh" /usr/local/sbin/radius-manager-pro-reset-admin
install -m 750 "$APP_DIR/ops/update.sh" /usr/local/sbin/radius-manager-pro-update
cat > /etc/tmpfiles.d/radius-manager-pro-update.conf <<'EOF'
d /run/radius-manager-pro-update 0770 root www-data - -
EOF
cat > /etc/systemd/system/radius-manager-pro-update.service <<'EOF'
[Unit]
Description=RADIUS Manager Pro safe GitHub updater
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
EnvironmentFile=$ENV_FILE
ExecStart=/usr/local/sbin/radius-manager-pro-update
EOF
cat > /etc/systemd/system/radius-manager-pro-update.path <<'EOF'
[Unit]
Description=Watch for RADIUS Manager Pro update requests

[Path]
PathExists=/run/radius-manager-pro-update/request
Unit=radius-manager-pro-update.service

[Install]
WantedBy=multi-user.target
EOF
systemd-tmpfiles --create /etc/tmpfiles.d/radius-manager-pro-update.conf
cat > /etc/systemd/system/radius-manager-pro-backup.service <<'EOF'
[Unit]
Description=RADIUS Manager Pro database backup
After=mariadb.service
Requires=mariadb.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/radius-manager-pro-backup
EOF
cat > /etc/systemd/system/radius-manager-pro-backup.timer <<'EOF'
[Unit]
Description=Daily RADIUS Manager Pro backup

[Timer]
OnCalendar=*-*-* 02:15:00
Persistent=true

[Install]
WantedBy=timers.target
EOF

cat > /etc/systemd/system/radius-manager-pro.service <<EOF
[Unit]
Description=RADIUS Manager Pro API
After=network.target mariadb.service
Requires=mariadb.service

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=$APP_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$APP_DIR/.venv/bin/uvicorn app.main:app --app-dir $APP_DIR/backend --host 127.0.0.1 --port 8000
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=$APP_DIR

[Install]
WantedBy=multi-user.target
EOF
chown -R root:www-data "$APP_DIR"
chmod -R 750 "$APP_DIR"
cat > /etc/nginx/sites-available/radius-manager-pro <<'EOF'
server {
    listen 80 default_server;
    server_name _;
    root /opt/radius-manager-pro/web;
    index index.html;
    client_max_body_size 2m;
    server_tokens off;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
    location = /index.html {
        add_header Cache-Control "no-store, max-age=0" always;
        try_files $uri =404;
    }
    location /api/ {
        proxy_pass http://127.0.0.1:8000/api/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_connect_timeout 5s;
        proxy_read_timeout 30s;
    }
    location = /admin/vpn { try_files /index.html =404; }
    location / { try_files $uri $uri/ =404; }
}
EOF
ln -sfn /etc/nginx/sites-available/radius-manager-pro /etc/nginx/sites-enabled/radius-manager-pro
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl daemon-reload
systemctl enable --now radius-manager-pro-backup.timer
systemctl enable --now radius-manager-pro-update.path
systemctl enable --now radius-manager-pro
systemctl restart radius-manager-pro nginx

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a
if [[ -n "${RMP_DOMAIN:-}" && -n "${RMP_EMAIL:-}" ]]; then
  apt-get install -y certbot python3-certbot-nginx
  sed -i "s/server_name _;/server_name $RMP_DOMAIN;/" /etc/nginx/sites-available/radius-manager-pro
  nginx -t
  systemctl reload nginx
  certbot --nginx --non-interactive --agree-tos --redirect -m "$RMP_EMAIL" -d "$RMP_DOMAIN"
  systemctl reload nginx
else
  echo "تحذير: لم يتم إعداد HTTPS. أضف RMP_DOMAIN وRMP_EMAIL إلى $ENV_FILE ثم أعد تشغيل المثبت بعد توجيه DNS إلى الخادم."
fi

echo "تم تثبيت أو تحديث RADIUS MANAGER PRO."
if [[ "$FIRST_INSTALL" -eq 1 ]]; then
  echo "بيانات دخول المدير الأولية:"
  echo "اسم المستخدم: admin"
  echo "كلمة المرور: $ADMIN_PASS"
  echo "احتفظ بها في مكان آمن؛ لن تظهر مجدداً عند التحديث."
fi
echo "FreeRADIUS SQL مُهيأ، لكن لم تُسجل أجهزة NAS أو بيانات المشتركين بعد."
