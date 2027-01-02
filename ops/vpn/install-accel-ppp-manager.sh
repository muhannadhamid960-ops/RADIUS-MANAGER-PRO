#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "$EUID" -ne 0 ]]; then
  echo "شغّل المثبّت بصلاحية root." >&2
  exit 1
fi
if ! command -v accel-pppd >/dev/null 2>&1; then
  echo "ACCEL-PPP غير مثبت؛ نفّذ install-accel-ppp.sh أولاً." >&2
  exit 1
fi

install -o root -g root -m 0755 "$(dirname "$0")/accel-ppp-manager.py" /usr/local/sbin/rmp-vpn-accel-ppp
install -d -o root -g root -m 0750 /usr/local/libexec
install -o root -g root -m 0750 "$(dirname "$0")/accel-ppp-control-server.py" /usr/local/libexec/rmp-vpn-accel-ppp-control-server.py
install -d -o root -g root -m 0755 /var/log/accel-ppp /var/lib/accel-ppp

cat > /etc/systemd/system/rmp-accel-ppp-daemon.service <<'UNIT'
[Unit]
Description=RADIUS MANAGER PRO ACCEL-PPP VPN Server
After=network-online.target freeradius.service strongswan-starter.service
Wants=network-online.target
Requires=freeradius.service

[Service]
Type=simple
ExecStartPre=/usr/local/sbin/rmp-vpn-accel-ppp prestart
ExecStart=/usr/sbin/accel-pppd -c /etc/accel-ppp.conf
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
ReadWritePaths=/run /var/log/accel-ppp /var/lib/accel-ppp
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/rmp-vpn-accel-ppp.socket <<'UNIT'
[Unit]
Description=RADIUS Manager Pro ACCEL-PPP control socket

[Socket]
ListenStream=/run/rmp-vpn-accel-ppp.sock
SocketUser=root
SocketGroup=www-data
SocketMode=0660
Accept=no

[Install]
WantedBy=sockets.target
UNIT

cat > /etc/systemd/system/rmp-vpn-accel-ppp.service <<'UNIT'
[Unit]
Description=RADIUS Manager Pro restricted ACCEL-PPP controller
Requires=rmp-vpn-accel-ppp.socket
After=network.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/bin/python3 /usr/local/libexec/rmp-vpn-accel-ppp-control-server.py
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=/etc /run
UNIT

systemctl daemon-reload
systemctl enable --now rmp-vpn-accel-ppp.socket
# Intentionally do not enable or start the listener before credentials, RADIUS
# trust, certificate paths, IP pools and network policy are configured.
echo "تم تثبيت مدير ACCEL-PPP ومقبس التحكم الآمن. المقبس مفعّل، لكن خدمة VPN نفسها متوقفة وغير مفعلة حتى إعداد الخادم والتحقق منه."
