# RADIUS MANAGER PRO

إدارة أولية لمزودي خدمة الإنترنت باستخدام FastAPI وSQLAlchemy وواجهة عربية RTL.

### تفعيل التحديث المباشر من لوحة التحكم على الخوادم المثبتة سابقاً

بعد سحب إصدار يحتوي على ميزة التحديث، نفّذ مرة واحدة:
```bash
sudo git -C /opt/radius-manager-pro fetch origin main
sudo git -C /opt/radius-manager-pro reset --hard origin/main
sudo bash /opt/radius-manager-pro/ops/install-updater.sh
sudo systemctl restart radius-manager-pro nginx
```
بعدها افتح **إعدادات النظام** واضغط **تحقق من توفر تحديث جديد**. عند توفر تحديث، اضغط **تنفيذ التحديث الآن** ووافق على التأكيد. ينشئ عامل التحديث نسخة احتياطية قبل جلب التغييرات، ويحدّث الاعتماديات ويطبق Alembic migrations ثم يعيد تشغيل التطبيق.

سجل التحديث:
```bash
sudo tail -n 100 /var/log/radius-manager-pro-update.log
```

التحديث المباشر مخصص للمستودع الرسمي والفرع `main`. يجب الاحتفاظ بمجلد Git داخل `/opt/radius-manager-pro/.git`. إذا كان غير موجود، أعد نشر المشروع من clone كامل أولاً. لا تُجرِ تحديثاً أثناء عمليات محاسبية حرجة، واحتفظ بنسخة احتياطية خارج الخادم أيضاً.

## الوظائف
- إدارة المشتركين والباقات والاشتراكات والفواتير والمدفوعات.
- دخول مدير محمي بـ Argon2 وJWT.
- FreeRADIUS SQL مع قاعدة مستقلة، إضافة NAS، مزامنة كلمات مرور المشتركين المشفرة، حدود السرعة، انتهاء الاشتراك، وعرض جلسات المحاسبة.
- RouterOS v7 REST عبر HTTPS: تخزين بيانات الدخول مشفرة، اختبار الاتصال، قراءة جلسات PPP وفصلها.
- نسخ احتياطي يومي لقاعدتي البيانات وملف الأسرار، مع الاحتفاظ بآخر 14 يوماً.
- تهيئة مخططات قاعدة البيانات عبر Alembic bootstrap migration غير هدّامة.

## التثبيت
على Ubuntu Server 24.04 أو أحدث، من مجلد المشروع الكامل:
```bash
sudo bash ops/preflight.sh
sudo bash install.sh
```
يفحص البرنامج إصدار Ubuntu والمساحة الحرة والملفات الأساسية قبل تثبيت الحزم، ويعرض تنبيهات عند وجود خدمات تستخدم منافذ النظام. يلزم توفر 2GB مساحة حرة على الأقل واتصال إنترنت.
عند التثبيت الأول تظهر كلمة مرور المدير مرة واحدة في الطرفية. احتفظ بها بأمان. لإعادة تعيينها لاحقاً شغّل `sudo radius-manager-pro-reset-admin` واحفظ كلمة المرور الجديدة فور ظهورها.

### تفعيل HTTPS
قبل التثبيت، أضف إلى `/etc/radius-manager-pro.env` بعد إنشائه أو أعد تشغيل المثبت بعد إضافته:
```bash
RMP_DOMAIN=radius.example.com
RMP_EMAIL=admin@example.com
```
يجب أن يشير سجل DNS إلى الخادم وأن يكون المنفذ 80 متاحاً للتحقق من Let's Encrypt. عند توفر القيمتين يهيئ المثبت شهادة TLS ويحول HTTP إلى HTTPS. لا تستخدم لوحة الإدارة أو ترسل أسراراً عبر الإنترنت قبل تفعيل HTTPS.

## تنزيل المشروع وتثبيته

المستودع متاح للعامة؛ يمكن تنزيله مباشرة على Ubuntu Server 24.04 أو أحدث دون إعداد Deploy Key:

```bash
sudo apt-get update
sudo apt-get install -y git
git clone https://github.com/muhannadhamid960-ops/RADIUS-MANAGER-PRO.git
cd RADIUS-MANAGER-PRO
sudo bash ops/preflight.sh
sudo bash install.sh
```

عند الحاجة إلى التحديث المباشر من لوحة التحكم، احتفظ بنسخة Git كاملة داخل `/opt/radius-manager-pro/.git`. لا تضع كلمات مرور أو مفاتيح وصول داخل أوامر التنزيل أو ملفات المستودع.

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

## المصادقة والأمان
- واجهات الإدارة محمية بتوكن JWT؛ استخدم حساب المدير الذي ينشئه المثبت.
- خزّن أسرار الراوتر وبيانات RADIUS في الخادم فقط، ولا تشاركها في تذاكر الدعم أو المحادثات.
- جلسة لوحة التحكم تعتمد على توكن محفوظ في تخزين المتصفح وتنتهي صلاحيتها بعد 8 ساعات؛ سجّل الخروج على الأجهزة المشتركة.
- أضف NAS وعناوينه المسموح بها إلى الجدار الناري، ولا تفتح منافذ RADIUS أو REST للعامة.

## حدود النسخة
- يلزم اختبار اتصال NAS وRouterOS الفعلي من شبكة الخادم قبل اعتمادها.
- لا يوجد دعم REST لأجهزة RouterOS v6؛ واجهة الإدارة تتطلب RouterOS v7 مع www-ssl وشهادة موثوقة.
- Alembic bootstrap migration موجود؛ يجب إضافة migration صريحة لكل تغيير لاحق في أعمدة الجداول واختبار استعادة النسخة الاحتياطية على خادم مستقل قبل الإنتاج.
- الواجهة الحالية لوحة عربية RTL مرتبطة بالـ API وتدعم إدارة المشتركين والباقات والاشتراكات والفواتير وأجهزة NAS وراوترات RouterOS v7 والجلسات. ملف التصميم التفاعلي الأصلي محفوظ كمرجع تطوير ولم يُحوّل بالكامل إلى واجهة تشغيلية؛ بعض أقسامه (مثل التقارير المتقدمة وإدارة المستخدمين والإعدادات) ما زالت خارج نطاق الواجهة الحالية.
- لا تعرض الخدمة على الإنترنت العام قبل إعداد HTTPS والجدار الناري.
