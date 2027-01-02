#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ "$EUID" -ne 0 ]]; then
  echo "شغّل هذا المثبّت بصلاحية root." >&2
  exit 1
fi
if [[ ! -f "$ROOT_DIR/ops/vpn/remote-port-forward-manager.py" || ! -f "$ROOT_DIR/ops/vpn/remote-port-forward-control-server.py" ]]; then
  echo "ملفات مدير تحويل المنافذ غير موجودة." >&2
  exit 1
fi
if ! command -v iptables >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y iptables
fi
install -o root -g root -m 0750 "$ROOT_DIR/ops/vpn/remote-port-forward-manager.py" /usr/local/sbin/rmp-remote-port-forward
install -d -o root -g root -m 0750 /usr/local/libexec
install -o root -g root -m 0750 "$ROOT_DIR/ops/vpn/remote-port-forward-control-server.py" /usr/local/libexec/rmp-remote-port-forward-control-server.py
install -d -o root -g root -m 0700 /var/lib/rmp-remote-port-forward

cat > /etc/systemd/system/rmp-remote-port-forward.socket <<'UNIT'
[Unit]
Description=RADIUS Manager Pro remote port forwarding control socket
[Socket]
ListenStream=/run/rmp-remote-port-forward.sock
SocketUser=root
SocketGroup=www-data
SocketMode=0660
Accept=no
[Install]
WantedBy=sockets.target
UNIT

cat > /etc/systemd/system/rmp-remote-port-forward.service <<'UNIT'
[Unit]
Description=RADIUS Manager Pro restricted remote port forwarding controller
Requires=rmp-remote-port-forward.socket
After=network.target
[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/bin/python3 /usr/local/libexec/rmp-remote-port-forward-control-server.py
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=/run /var/lib/rmp-remote-port-forward
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/rmp-remote-port-forward-restore.service <<'UNIT'
[Unit]
Description=Restore explicitly enabled RMP remote router port forwarding
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/rmp-remote-port-forward restore
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=/var/lib/rmp-remote-port-forward
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now rmp-remote-port-forward.socket
systemctl enable rmp-remote-port-forward-restore.service
echo "تم تثبيت مدير تحويل المنافذ. لم تُضف أي قاعدة Firewall ولم يتم تفعيل IPv4 forwarding."
