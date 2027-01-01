#!/usr/bin/env bash
set -Eeuo pipefail

fail() { echo "فشل فحص ما قبل التثبيت: $*" >&2; exit 1; }
warn() { echo "تنبيه: $*" >&2; }

[[ "${EUID}" -eq 0 ]] || fail "شغّل الفحص بصلاحية root: sudo bash ops/preflight.sh"
[[ -r /etc/os-release ]] || fail "تعذر تحديد نظام التشغيل."
. /etc/os-release
[[ "${ID:-}" == "ubuntu" ]] || fail "النظام المدعوم هو Ubuntu Server فقط."
if ! dpkg --compare-versions "${VERSION_ID}" ge "24.04"; then
  fail "يتطلب Ubuntu 24.04 LTS أو أحدث؛ الإصدار الحالي هو ${VERSION_ID}."
fi

for command in apt-get systemctl python3 df awk; do
  command -v "$command" >/dev/null 2>&1 || fail "الأمر المطلوب غير موجود: $command"
done

AVAILABLE_MB="$(df -Pm / | awk 'NR==2 {print $4}')"
[[ "${AVAILABLE_MB:-0}" =~ ^[0-9]+$ ]] || fail "تعذر قراءة المساحة الحرة."
(( AVAILABLE_MB >= 2048 )) || fail "يلزم توفر 2GB على الأقل في القسم الجذري؛ المتاح ${AVAILABLE_MB}MB."

SOURCE_DIR="${RMP_SOURCE_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
for required in install.sh backend/app/main.py backend/requirements.txt web/index.html radius/setup.sh; do
  [[ -f "$SOURCE_DIR/$required" ]] || fail "ملف المشروع غير موجود: $SOURCE_DIR/$required"
done

if ! getent hosts archive.ubuntu.com >/dev/null 2>&1; then
  warn "تعذر التحقق من DNS إلى archive.ubuntu.com؛ تأكد من اتصال الإنترنت قبل التثبيت."
fi

for port in 80 443 1812 1813 3306 8000; do
  if command -v ss >/dev/null 2>&1 && ss -lntup 2>/dev/null | awk -v p=":$port" '$5 ~ p"$" {found=1} END {exit !found}'; then
    case "$port" in
      80|443) warn "المنفذ $port مستخدم حالياً؛ سيتطلب ذلك مراجعة إعداد Nginx/HTTPS." ;;
      1812|1813) warn "منفذ RADIUS $port مستخدم؛ تحقق من عدم وجود خدمة RADIUS أخرى." ;;
      3306|8000) warn "المنفذ $port مستخدم؛ تأكد من عدم تعارض قواعد البيانات أو التطبيق." ;;
    esac
  fi
done

echo "نجح فحص ما قبل التثبيت على Ubuntu ${VERSION_ID}."
echo "المساحة الحرة في /: ${AVAILABLE_MB}MB."
