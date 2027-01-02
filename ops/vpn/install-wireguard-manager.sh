#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MANAGER_SOURCE="$ROOT_DIR/ops/vpn/wireguard-manager.py"
INSTALL_PATH="/usr/local/libexec/rmp-vpn-wireguard.py"
WRAPPER="/usr/local/sbin/rmp-vpn-wireguard"
SUDOERS="/etc/sudoers.d/rmp-vpn-wireguard"

if [[ "${EUID}" -ne 0 ]]; then
  echo "شغّل هذا المثبّت بصلاحية root." >&2
  exit 1
fi
if [[ ! -f "$MANAGER_SOURCE" ]]; then
  echo "ملف مدير WireGuard غير موجود: $MANAGER_SOURCE" >&2
  exit 1
fi
if ! command -v apt-get >/dev/null 2>&1; then
  echo "هذا المثبّت مخصص لتوزيعات Ubuntu/Debian." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y wireguard-tools

install -d -o root -g root -m 0750 /usr/local/libexec
install -o root -g root -m 0750 "$MANAGER_SOURCE" "$INSTALL_PATH"
cat > "$WRAPPER" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 /usr/local/libexec/rmp-vpn-wireguard.py "$@"
EOF
chown root:root "$WRAPPER"
chmod 0750 "$WRAPPER"

cat > "$SUDOERS" <<'EOF'
# Only the fixed RADIUS MANAGER PRO WireGuard helper is permitted.
www-data ALL=(root) NOPASSWD: /usr/local/sbin/rmp-vpn-wireguard status
www-data ALL=(root) NOPASSWD: /usr/local/sbin/rmp-vpn-wireguard start
www-data ALL=(root) NOPASSWD: /usr/local/sbin/rmp-vpn-wireguard stop
www-data ALL=(root) NOPASSWD: /usr/local/sbin/rmp-vpn-wireguard restart
www-data ALL=(root) NOPASSWD: /usr/local/sbin/rmp-vpn-wireguard apply
EOF
chmod 0440 "$SUDOERS"
visudo -cf "$SUDOERS"
echo "تم تثبيت مدير WireGuard الآمن. لم يتم فتح منافذ الجدار الناري ولم يتم تشغيل النفق."
