# RADIUS MANAGER PRO

إدارة أولية لمزودي خدمة الإنترنت باستخدام FastAPI وSQLAlchemy وواجهة عربية RTL.

## الوظائف
- إدارة المشتركين والباقات والاشتراكات والفواتير والمدفوعات.
- دخول مدير محمي بـ Argon2 وJWT.
- إعداد FreeRADIUS SQL وقاعدة مستقلة، وإضافة NAS من لوحة الإدارة.
- تخزين كلمة مرور RADIUS للمشترك مشفرة في قاعدة التطبيق، ثم مزامنتها إلى `radcheck` عند الطلب.
- تطبيق سرعة الباقة عبر `Mikrotik-Rate-Limit` وعرض جلسات `radacct`.

## التثبيت
على Ubuntu Server، من مجلد المشروع:
```bash
sudo bash install.sh
```
عند التثبيت الأول تظهر كلمة مرور المدير مرة واحدة في الطرفية. احتفظ بها بأمان.

## ربط MikroTik
1. سجل عنوان IP الخاص بالراوتر الذي سيصدر منه طلبات RADIUS من تبويب أجهزة MikroTik.
2. استخدم الـ Shared Secret نفسه عند تعريف RADIUS Client على RouterOS.
3. فعّل RADIUS للمصادقة والمحاسبة لخدمات PPP/HotSpot المطلوبة.
4. أدخل كلمة مرور RADIUS لكل مشترك من صفحة المشتركين، وأنشئ له اشتراكاً فعالاً.
5. اختبر اتصال المصادقة والمحاسبة من شبكة موثوقة فقط.

مثال إعداد RouterOS (استبدل القيم):
```routeros
/radius add service=ppp,hotspot address=<RADIUS_SERVER_IP> secret=<NAS_SHARED_SECRET> authentication-port=1812 accounting-port=1813
/ppp aaa set use-radius=yes accounting=yes interim-update=5m
```
تأكد من السماح بحزم UDP 1812 و1813 من عناوين NAS الموثوقة فقط.

## حدود النسخة
- تكامل RouterOS API لإدارة الراوترات والفصل الفوري وCoA لم يكتمل.
- لا يوجد HTTPS تلقائي دون اسم نطاق وشهادة TLS.
- يلزم Alembic للمخططات وترقية قواعد البيانات، ونسخ احتياطي مجدول قبل الإنتاج.
- تصميم HTML الأصلي لم يدمج بعد.
