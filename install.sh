#!/usr/bin/env bash
set -Eeuo pipefail
APP_DIR="/opt/radius-manager-pro"
APP_USER="radiusmgr"
DB_NAME="radius_manager"
DB_USER="radius_manager"
if [[ $EUID -ne 0 ]]; then echo "Run with sudo: sudo bash install.sh"; exit 1; fi
echo "[1/6] Installing Ubuntu packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3 python3-venv python3-pip mariadb-server freeradius freeradius-mysql nginx curl openssl
id "$APP_USER" >/dev/null 2>&1 || useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$APP_USER"
mkdir -p "$APP_DIR"
cp -a . "$APP_DIR/"
chown -R "$APP_USER":"$APP_USER" "$APP_DIR"
echo "[2/6] Preparing MariaDB..."
systemctl enable --now mariadb
DB_PASS="$(openssl rand -hex 24)"
mariadb <<SQL
CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
ALTER USER '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'localhost';
FLUSH PRIVILEGES;
SQL
echo "[3/6] Installing Python dependencies..."
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --upgrade pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/backend/requirements.txt"
install -d -m 0750 -o root -g "$APP_USER" /etc/radius-manager-pro
cat > /etc/radius-manager-pro/app.env <<EOF
APP_ENV=production
DATABASE_URL=mysql+pymysql://$DB_USER:$DB_PASS@127.0.0.1:3306/$DB_NAME
EOF
chmod 0640 /etc/radius-manager-pro/app.env
echo "[4/6] Creating systemd service..."
cat > /etc/systemd/system/radius-manager-pro.service <<EOF
[Unit]
Description=RADIUS Manager Pro API
After=network.target mariadb.service
[Service]
User=$APP_USER
Group=$APP_USER
WorkingDirectory=$APP_DIR
EnvironmentFile=/etc/radius-manager-pro/app.env
ExecStart=$APP_DIR/.venv/bin/uvicorn app.main:app --app-dir $APP_DIR/backend --host 127.0.0.1 --port 8000
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
[Install]
WantedBy=multi-user.target
EOF
echo "[5/6] Configuring Nginx..."
cat > /etc/nginx/sites-available/radius-manager-pro <<EOF
server {
 listen 80 default_server;
 server_name _;
 root $APP_DIR/web;
 index index.html;
 location /api/ { proxy_pass http://127.0.0.1:8000/api/; proxy_set_header Host \$host; proxy_set_header X-Real-IP \$remote_addr; }
 location / { try_files \$uri \$uri/ =404; }
}
EOF
ln -sf /etc/nginx/sites-available/radius-manager-pro /etc/nginx/sites-enabled/radius-manager-pro
rm -f /etc/nginx/sites-enabled/default
nginx -t
echo "[6/6] Starting application..."
systemctl daemon-reload
systemctl enable --now radius-manager-pro
systemctl restart nginx
echo "Initial deployment installed. Dashboard: http://SERVER-IP/"
echo "API health: http://SERVER-IP/api/health"
echo "WARNING: Not production-ready until admin authentication, HTTPS, and firewall restrictions are configured."
