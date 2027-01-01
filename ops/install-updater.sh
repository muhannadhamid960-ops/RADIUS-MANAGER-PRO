#!/usr/bin/env bash
set -Eeuo pipefail
APP_DIR="/opt/radius-manager-pro"
REPO="muhannadhamid960-ops/RADIUS-MANAGER-PRO"
RAW="https://raw.githubusercontent.com/${REPO}/main"
if [[ "${EUID}" -ne 0 ]]; then echo "Run with sudo" >&2; exit 1; fi
if [[ ! -d "$APP_DIR/.git" ]]; then
  echo "لم يتم العثور على مجلد Git داخل $APP_DIR. أعد استنساخ المستودع مع مجلد .git أولاً." >&2
  exit 1
fi
REMOTE="$(git -C "$APP_DIR" remote get-url origin)"
case "$REMOTE" in
  "https://github.com/${REPO}.git"|"git@github.com:${REPO}.git") ;;
  *) echo "عنوان المستودع غير مطابق: $REMOTE" >&2; exit 1 ;;
esac
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
curl -fsSL "$RAW/ops/update.sh" -o "$TMP"
install -o root -g root -m 750 "$TMP" /usr/local/sbin/radius-manager-pro-update
cat > /etc/tmpfiles.d/radius-manager-pro-update.conf <<'EOF'
f /run/radius-manager-pro-update.request 0660 root www-data - -
EOF
cat > /etc/systemd/system/radius-manager-pro-update.service <<'EOF'
[Unit]
Description=RADIUS Manager Pro safe GitHub updater
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/radius-manager-pro-update
EOF
cat > /etc/systemd/system/radius-manager-pro-update.path <<'EOF'
[Unit]
Description=Watch for RADIUS Manager Pro update requests

[Path]
PathExists=/run/radius-manager-pro-update.request
Unit=radius-manager-pro-update.service

[Install]
WantedBy=multi-user.target
EOF
systemd-tmpfiles --create /etc/tmpfiles.d/radius-manager-pro-update.conf
systemctl daemon-reload
systemctl enable --now radius-manager-pro-update.path
echo "تم تفعيل التحديث المباشر. ارجع إلى لوحة التحكم واستخدم إعدادات النظام."
