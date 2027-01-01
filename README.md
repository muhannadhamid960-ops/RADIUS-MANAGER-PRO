# RADIUS MANAGER PRO

إدارة أولية لمزودي خدمة الإنترنت باستخدام FastAPI وSQLAlchemy وواجهة عربية RTL.

## الوظائف
- إدارة المشتركين والباقات والاشتراكات والفواتير والمدفوعات.
- دخول مدير محمي بـ Argon2 وJWT.
- FreeRADIUS SQL مع قاعدة مستقلة، إضافة NAS، مزامنة كلمات مرور المشتركين المشفرة، حدود السرعة، انتهاء الاشتراك، وعرض جلسات المحاسبة.
- نسخ احتياطي يومي لقاعدتي التطبيق وRADIUS وملف الأسرار، مع الاحتفاظ بآخر 14 يوماً.

## التثبيت
على Ubuntu Server، من مجلد المشروع:
```bash
sudo bash install.sh
```
عند التثبيت الأول تظهر كلمة مرور المدير مرة واحدة في الطرفية. احتفظ بها بأمان.

## ربط MikroTik
1. سجل عنوان IP الفعلي الذي سيصدر منه الراوتر طلبات RADIUS من تبويب أجهزة MikroTik.
2. أدخل كلمة مرور RADIUS لكل مشترك، وأنشئ له اشتراكاً فعالاً.
3. على RouterOS v7 أنشئ مجموعة ومستخدماً مخصصين، وثبّت شهادة TLS موثوقة لخدمة www-ssl:
```routeros
/user/group/add name=rmp-api policy=read,write,rest-api
/user/add name=rmp-api group=rmp-api password=<STRONG_PASSWORD>
/ip/service/set www-ssl disabled=no certificate=<TRUSTED_CERTIFICATE>
```
4. أضف الراوتر في لوحة الإدارة بعنوان HTTPS، والمنفذ 443. يجب أن تكون شهادة HTTPS موثوقة؛ لا يتم تعطيل التحقق من الشهادة.\n5. في RouterOS استبدل القيم التالية:
```routeros
/radius add service=ppp,hotspot address=<RADIUS_SERVER_IP> secret=<NAS_SHARED_SECRET> authentication-port=1812 accounting-port=1813
/ppp aaa set use-radius=yes accounting=yes interim-update=5m
```
6. فعّل استقبال رسائل الفصل على الراوتر بالأمر `/radius incoming set accept=yes port=1700`، وافتح UDP 1812 و1813 و1700 من عناوين NAS الموثوقة فقط. زر «فصل» في الجلسات يستخدم Disconnect-Message عبر radclient.

MikroTik يفسر `Mikrotik-Rate-Limit` بصيغة rx/tx من منظور الراوتر: rx رفع المشترك وtx تنزيله. راجع [وثائق MikroTik الرسمية](https://help.mikrotik.com/docs/spaces/ROS/pages/328097/RADIUS).

## النسخ الاحتياطي
يعمل المؤقت يومياً الساعة 02:15 UTC ويحفظ الملفات في `/var/backups/radius-manager-pro` مع حذف ما يتجاوز 14 يوماً. تحتوي النسخة على بيانات RADIUS الحساسة وأسرار الخادم؛ احمِ الخادم والقرص، وانقل النسخ إلى تخزين مشفر خارج الخادم.

## ما لم يكتمل
- RouterOS API لإدارة الأجهزة والفصل الفوري وCoA.
- HTTPS تلقائي (يحتاج اسم نطاق).
- migrations عبر Alembic واختبار استعادة backup على خادم مستقل.
- دمج تصميم HTML الأصلي بالكامل.
- لا يعد هذا النظام جاهزاً للإنتاج حتى يتم اختبار اتصال MikroTik الفعلي وتأمين HTTPS والجدار الناري.
