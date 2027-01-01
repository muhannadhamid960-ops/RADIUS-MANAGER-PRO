# RADIUS MANAGER PRO

إدارة أولية لمزودي خدمة الإنترنت باستخدام FastAPI وSQLAlchemy وواجهة عربية RTL.

## الوظائف
- إدارة المشتركين والباقات والاشتراكات والفواتير والمدفوعات.
- دخول مدير محمي بـ Argon2 وJWT.
- FreeRADIUS SQL مع قاعدة مستقلة، إضافة NAS، مزامنة كلمات مرور المشتركين المشفرة، حدود السرعة، انتهاء الاشتراك، وعرض جلسات المحاسبة.
- RouterOS v7 REST عبر HTTPS: تخزين بيانات الدخول مشفرة، اختبار الاتصال، قراءة جلسات PPP وفصلها.
- نسخ احتياطي يومي لقاعدتي البيانات وملف الأسرار، مع الاحتفاظ بآخر 14 يوماً.
- تهيئة مخططات قاعدة البيانات عبر Alembic bootstrap migration غير هدّامة.

## التثبيت
على Ubuntu Server، من مجلد المشروع:
```bash
sudo bash install.sh
```
عند التثبيت الأول تظهر كلمة مرور المدير مرة واحدة في الطرفية. احتفظ بها بأمان. لإعادة تعيينها لاحقاً شغّل `sudo radius-manager-pro-reset-admin` واحفظ كلمة المرور الجديدة فور ظهورها.

### تفعيل HTTPS
قبل التثبيت، أضف إلى `/etc/radius-manager-pro.env` بعد إنشائه أو أعد تشغيل المثبت بعد إضافته:
```bash
RMP_DOMAIN=radius.example.com
RMP_EMAIL=admin@example.com
```
يجب أن يشير سجل DNS إلى الخادم وأن يكون المنفذ 80 متاحاً للتحقق من Let's Encrypt. عند توفر القيمتين يهيئ المثبت شهادة TLS ويحول HTTP إلى HTTPS. لا تستخدم لوحة الإدارة أو ترسل أسراراً عبر الإنترنت قبل تفعيل HTTPS.

## ربط MikroTik
1. على RouterOS v7 أنشئ مجموعة ومستخدماً مخصصين وثبّت شهادة TLS موثوقة لخدمة www-ssl:
```routeros
/user/group/add name=rmp-api policy=read,write,rest-api
/user/add name=rmp-api group=rmp-api password=<STRONG_PASSWORD>
/ip/service/set www-ssl disabled=no certificate=<TRUSTED_CERTIFICATE>
```
2. أضف الراوتر في لوحة الإدارة بعنوان HTTPS والمنفذ 443. لا يتم تعطيل التحقق من الشهادة.
3. سجل عنوان NAS الفعلي الذي سيصدر منه طلبات RADIUS، وأدخل كلمة مرور RADIUS لكل مشترك وأنشئ اشتراكاً فعالاً.
4. إعداد RADIUS على RouterOS (استبدل القيم):
```routeros
/radius add service=ppp,hotspot address=<RADIUS_SERVER_IP> secret=<NAS_SHARED_SECRET> authentication-port=1812 accounting-port=1813
/ppp aaa set use-radius=yes accounting=yes interim-update=5m
```
5. فعّل استقبال رسائل الفصل وافتح UDP 1812 و1813 و1700 من عناوين NAS الموثوقة فقط:
```routeros
/radius incoming set accept=yes port=1700
```
MikroTik يفسر `Mikrotik-Rate-Limit` بصيغة rx/tx من منظور الراوتر: rx رفع المشترك وtx تنزيله. راجع [وثائق MikroTik الرسمية](https://help.mikrotik.com/docs/spaces/ROS/pages/328097/RADIUS).

## النسخ الاحتياطي
يعمل المؤقت يومياً الساعة 02:15 ويحفظ الملفات في `/var/backups/radius-manager-pro` مع حذف ما يتجاوز 14 يوماً. تحتوي النسخة على بيانات RADIUS الحساسة وأسرار الخادم؛ احمِ الخادم والقرص وانقل النسخ إلى تخزين مشفر خارج الخادم.

## حدود النسخة
- يلزم اختبار اتصال NAS وRouterOS الفعلي من شبكة الخادم قبل اعتمادها.
- لا يوجد دعم REST لأجهزة RouterOS v6؛ واجهة الإدارة تتطلب RouterOS v7 مع www-ssl وشهادة موثوقة.
- Alembic bootstrap migration موجود؛ يجب إضافة migration صريحة لكل تغيير لاحق في أعمدة الجداول واختبار استعادة النسخة الاحتياطية على خادم مستقل قبل الإنتاج.
- تصميم HTML الأصلي لم يدمج بعد.
- لا تعرض الخدمة على الإنترنت العام قبل إعداد HTTPS والجدار الناري.
