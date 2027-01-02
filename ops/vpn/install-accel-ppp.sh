#!/usr/bin/env bash
set -Eeuo pipefail

# Build the official ACCEL-PPP release used for L2TPv2 and SSTP.
# This installer deliberately does not write VPN credentials, open firewall
# ports, enable forwarding, or start a VPN listener.
VERSION="1.14.0"
SOURCE_URL="https://github.com/accel-ppp/accel-ppp.git"
BUILD_ROOT="/usr/local/src/rmp-accel-ppp"
SOURCE_DIR="$BUILD_ROOT/source"
BUILD_DIR="$BUILD_ROOT/build"
INSTALL_MARKER="/usr/local/share/radius-manager-pro/accel-ppp-version"

if [[ "$EUID" -ne 0 ]]; then
  echo "شغّل المثبّت بصلاحية root." >&2
  exit 1
fi
if [[ ! -r /etc/os-release ]]; then
  echo "تعذر تحديد نظام التشغيل." >&2
  exit 1
fi
. /etc/os-release
if [[ "${ID:-}" != "ubuntu" || "${VERSION_ID:-}" != "24.04" ]]; then
  echo "هذا المثبّت مُعتمد حالياً لـ Ubuntu 24.04 فقط." >&2
  exit 1
fi

# Fast path only when both ACCEL-PPP and the exact strongSwan starter unit
# dependency are already installed. Older installations must still receive it.
if command -v accel-pppd >/dev/null 2>&1 && [[ -f "$INSTALL_MARKER" ]] \
  && [[ "$(cat "$INSTALL_MARKER")" == "$VERSION" ]] \
  && dpkg-query -W -f='${Status}' strongswan-starter 2>/dev/null | grep -qx 'install ok installed'; then
  echo "ACCEL-PPP $VERSION و strongSwan starter مثبتان بالفعل."
  bash "$(dirname "$0")/install-accel-ppp-manager.sh"
  exit 0
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates git cmake build-essential pkg-config \
  libssl-dev libpcre2-dev strongswan strongswan-starter

# If only the dependency was missing, do not rebuild the already verified daemon.
if command -v accel-pppd >/dev/null 2>&1 && [[ -f "$INSTALL_MARKER" ]] \
  && [[ "$(cat "$INSTALL_MARKER")" == "$VERSION" ]]; then
  echo "تم استكمال تبعيات strongSwan دون إعادة بناء ACCEL-PPP."
  bash "$(dirname "$0")/install-accel-ppp-manager.sh"
  exit 0
fi

install -d -o root -g root -m 0755 "$BUILD_ROOT"
if [[ ! -d "$SOURCE_DIR/.git" ]]; then
  git clone --depth 1 --branch "$VERSION" "$SOURCE_URL" "$SOURCE_DIR"
else
  git -C "$SOURCE_DIR" fetch --depth 1 origin "refs/tags/$VERSION:refs/tags/$VERSION"
  git -C "$SOURCE_DIR" checkout --detach "refs/tags/$VERSION"
fi

git -C "$SOURCE_DIR" describe --tags --exact-match | grep -Fx "$VERSION" >/dev/null
cmake -S "$SOURCE_DIR" -B "$BUILD_DIR" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=/usr \
  -DSYSCONFDIR=/etc \
  -DLOG_PGSQL_DEPRECATED=FALSE
cmake --build "$BUILD_DIR" --parallel "$(nproc)"
cmake --install "$BUILD_DIR"

install -d -o root -g root -m 0755 /usr/local/share/radius-manager-pro
printf '%s\n' "$VERSION" > "$INSTALL_MARKER"
chmod 0644 "$INSTALL_MARKER"

echo "تم تثبيت ACCEL-PPP $VERSION و strongSwan."
echo "لم يتم إنشاء إعدادات مستخدمين، أو تشغيل خدمات VPN، أو فتح منافذ الشبكة."

# Install the guarded systemd unit and controller, but leave the VPN listener disabled.
bash "$(dirname "$0")/install-accel-ppp-manager.sh"
