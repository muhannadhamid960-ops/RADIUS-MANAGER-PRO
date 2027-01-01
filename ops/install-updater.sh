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
printf '%s\n' 'www-data ALL=(root) NOPASSWD: /usr/local/sbin/radius-manager-pro-update' > /etc/sudoers.d/radius-manager-pro-update
chmod 440 /etc/sudoers.d/radius-manager-pro-update
visudo -cf /etc/sudoers.d/radius-manager-pro-update
echo "تم تفعيل التحديث المباشر. ارجع إلى لوحة التحكم واستخدم إعدادات النظام."
