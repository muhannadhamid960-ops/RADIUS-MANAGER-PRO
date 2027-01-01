# RADIUS MANAGER PRO

نظام إدارة مزودي خدمة الإنترنت (ISP) بواجهة عربية RTL وخدمات API قابلة للتوسع.

## الحالة الحالية
هذه نسخة تأسيسية مبكرة. يتضمن المستودع API أولياً لإدارة المشتركين ومخطط تثبيت Ubuntu يجهز Python وMariaDB وFreeRADIUS وNginx وخدمة systemd. المصادقة الإدارية، ربط FreeRADIUS الفعلي، إدارة الباقات والفواتير، وربط MikroTik ما زالت ضمن مراحل التطوير؛ لذلك لا تعتبر النسخة جاهزة للإنتاج.

## التثبيت التجريبي على Ubuntu 24.04
بعد إضافة ملفات المشروع كاملة:
```bash
git clone https://github.com/muhannadhamid960-ops/RADIUS-MANAGER-PRO.git
cd RADIUS-MANAGER-PRO
sudo bash install.sh
```

## التطوير المحلي
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
uvicorn app.main:app --app-dir backend --reload
```

فحص الخدمة: `/api/health`.

## الأمان
لا تضع كلمات مرور أو مفاتيح أجهزة في Git. لا تعرض الخدمة على الإنترنت العام قبل إضافة تسجيل الدخول والصلاحيات وHTTPS وتقييد الوصول إلى لوحة الإدارة.
