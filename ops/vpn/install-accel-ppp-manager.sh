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
install -d -o root -g root -m 0755 /var/log/accel-ppp /var/lib/accel-ppp

cat > /etc/systemd/system/rmp-accel-ppp.service <<'UNIT'
[Unit]
Description=RADIUS MANAGER PRO ACCEL-PPP VPN Server
After=network-online.target freeradius.service
Wants=network-online.target
Requires=freeradius.service

[Service]
Type=simple
ExecStart=/usr/sbin/accel-pppd -c /etc/accel-ppp.conf
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
ReadWritePaths=/run /var/log/accel-ppp /var/lib/accel-ppp
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
# Intentionally do not enable or start the listener before credentials, RADIUS
# trust, certificate paths, IP pools and network policy are configured.
echo "تم تثبيت مدير ACCEL-PPP ووحدة systemd. الخدمة متوقفة وغير مفعلة حتى إعداد الخادم والتحقق منه."
