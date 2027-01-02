#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MANAGER_SOURCE="$ROOT_DIR/ops/vpn/wireguard-manager.py"
INSTALL_PATH="/usr/local/libexec/rmp-vpn-wireguard.py"
WRAPPER="/usr/local/sbin/rmp-vpn-wireguard"
CONTROL_SERVER_SOURCE="$ROOT_DIR/ops/vpn/wireguard-control-server.py"
CONTROL_SERVER="/usr/local/libexec/rmp-vpn-wireguard-control-server.py"

if [[ "${EUID}" -ne 0 ]]; then
  echo "شغّل هذا المثبّت بصلاحية root." >&2
  exit 1
fi
if [[ ! -f "$MANAGER_SOURCE" || ! -f "$CONTROL_SERVER_SOURCE" ]]; then
  echo "ملف مدير WireGuard غير موجود: $MANAGER_SOURCE" >&2
  exit 1
fi
if ! command -v apt-get >/dev/null 2>&1; then
  echo "هذا المثبّت مخصص لتوزيعات Ubuntu/Debian." >&2
  exit 1
fi

if ! command -v wg >/dev/null 2>&1 || ! command -v wg-quick >/dev/null 2>&1 || ! command -v ping >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  packages=()
  command -v wg >/dev/null 2>&1 && command -v wg-quick >/dev/null 2>&1 || packages+=(wireguard-tools)
  command -v ping >/dev/null 2>&1 || packages+=(iputils-ping)
  apt-get install -y "${packages[@]}"
fi

install -d -o root -g root -m 0750 /usr/local/libexec
install -o root -g root -m 0750 "$MANAGER_SOURCE" "$INSTALL_PATH"
cat > "$WRAPPER" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 /usr/local/libexec/rmp-vpn-wireguard.py "$@"
EOF
chown root:root "$WRAPPER"
chmod 0750 "$WRAPPER"

install -o root -g root -m 0750 "$CONTROL_SERVER_SOURCE" "$CONTROL_SERVER"
rm -f /etc/sudoers.d/rmp-vpn-wireguard

cat > /etc/systemd/system/rmp-vpn-wireguard.socket <<'EOF'
[Unit]
Description=RADIUS Manager Pro WireGuard control socket

[Socket]
ListenStream=/run/rmp-vpn-wireguard.sock
SocketUser=root
SocketGroup=www-data
SocketMode=0660
Accept=no

[Install]
WantedBy=sockets.target
EOF

cat > /etc/systemd/system/rmp-vpn-wireguard.service <<'EOF'
[Unit]
Description=RADIUS Manager Pro restricted WireGuard controller
Requires=rmp-vpn-wireguard.socket
After=network.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/bin/python3 /usr/local/libexec/rmp-vpn-wireguard-control-server.py
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=/etc/wireguard
EOF

systemctl daemon-reload
systemctl enable --now rmp-vpn-wireguard.socket
echo "تم تثبيت مدير WireGuard عبر مقبس محلي محدود الصلاحيات. لم يتم فتح منافذ الجدار الناري ولم يتم تشغيل النفق."
