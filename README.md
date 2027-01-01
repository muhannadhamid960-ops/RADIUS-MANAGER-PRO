# RADIUS MANAGER PRO

نظام إدارة مزودي خدمة الإنترنت (ISP) بواجهة عربية RTL وخدمات API قابلة للتوسع.

## الحالة الحالية
نسخة تأسيسية مبكرة: واجهة RTL أولية، API لإضافة وعرض المشتركين وتغيير حالتهم، ومخطط تثبيت Ubuntu يجهز Python وMariaDB وFreeRADIUS وNginx وخدمة systemd. المصادقة الإدارية، ربط FreeRADIUS الفعلي، الباقات والفواتير، وربط MikroTik لم تكتمل بعد؛ لا تستخدمها كمنظومة إنتاجية حالياً.

## تثبيت تجريبي على Ubuntu 24.04
```bash
git clone https://github.com/muhannadhamid960-ops/RADIUS-MANAGER-PRO.git
cd RADIUS-MANAGER-PRO
sudo bash install.sh
```
ثم افتح `http://SERVER-IP/` وافحص الخدمة عبر `/api/health`.

## تطوير محلي
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
uvicorn app.main:app --app-dir backend --reload
```

## الأمان
لا تضع أسراراً في Git. يلزم إضافة تسجيل الدخول والصلاحيات وHTTPS وتقييد الوصول قبل إتاحة النظام على الإنترنت.
