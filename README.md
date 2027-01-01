# RADIUS MANAGER PRO

منصة إدارة مزودي خدمة الإنترنت (ISP) مع واجهة عربية RTL وتكامل فعلي مع FreeRADIUS وMariaDB وMikroTik RouterOS.

## الحالة
- Ubuntu Server 24.04 LTS
- Python/FastAPI backend
- MariaDB database
- FreeRADIUS authentication/accounting
- MikroTik RouterOS API integration
- Arabic RTL web dashboard
- Nginx reverse proxy and systemd service
- One-command installer: `sudo bash install.sh`

## مبادئ التنفيذ
1. لا توجد عمليات شكلية أو بيانات تجريبية في الوظائف التشغيلية.
2. جميع عمليات المشتركين والباقات والجلسات والفوترة تحفظ في قاعدة البيانات.
3. لا تُحذف بيانات المستخدم عند التحديث؛ التحديثات تستخدم migrations ونسخاً احتياطية.
4. تُحفظ الأسرار في ملف بيئة بصلاحيات مقيدة ولا تُرفع إلى Git.
5. يجب اختبار التثبيت والتكاملات قبل إعلان الإصدار جاهزاً للإنتاج.

## التثبيت
سيتم توفير `install.sh` بعد اكتمال مكونات التطبيق واختبارها على Ubuntu 24.04.

## الوحدات المستهدفة
- Dashboard
- Subscribers and service plans
- MikroTik routers
- RADIUS authentication and accounting
- Active sessions
- Invoices, payments and service status
- Audit log, backups and system settings

## Security
Never commit production credentials, database passwords, RADIUS shared secrets, or router credentials.
