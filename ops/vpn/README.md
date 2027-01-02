# مدير WireGuard المركزي

هذه المرحلة تضيف مدير خدمة محدود الصلاحيات لخادم WireGuard على Ubuntu.

## التثبيت

بعد نشر تحديث RADIUS MANAGER PRO على الخادم:

```bash
sudo bash /opt/radius-manager-pro/ops/vpn/install-wireguard-manager.sh
```

يثبت المثبّت `wireguard-tools` ومدير التحكم المحلي عبر Unix socket، ويشغّل socket فقط. لا ينشئ نفقاً ولا يفتح منافذ UFW أو AWS Security Group.

## التشغيل من لوحة النظام

1. افتح VPN ثم WireGuard ثم Server.
2. احفظ عنوان الخادم والمنفذ وشبكة النفق.
3. أضف عملاء MikroTik WireGuard من تبويب Clients (يتطلب RouterOS 7 أو أحدث).
4. استخدم «تطبيق الإعدادات وتشغيل النفق» لإنشاء `/etc/wireguard/wg0.conf` وإعادة تشغيل الخدمة.
5. تحقق من الحالة من زر «التحقق من حالة الخدمة».

## حدود الأمان

- لا يسمح مدير root إلا بتوجيهات WireGuard المحددة، ويرفض `PostUp` و`PostDown` وأي توجيه قد ينفذ أوامر shell.
- ملف `wg0.conf` ينشأ بصلاحية root وقراءة/كتابة للمالك فقط.
- الاتصال بين API ومدير root يتم عبر socket محلي بصلاحية root:www-data، دون sudo عام أو أوامر shell قادمة من API.
- المفتاح الخاص لا يعاد إلى واجهة المتصفح؛ يمر عبر socket المحلي إلى المدير فقط.
- لا يفتح المثبّت منفذ UDP 51820. قبل فتحه، راجع قواعد AWS Security Group وعنوان الخادم العام وتأكد من عدم التأثير على SSH.
- نجاح تطبيق الإعدادات لا يثبت أن MikroTik متصل؛ يجب التحقق من handshake وحركة البيانات في مرحلة المراقبة.

## ما لم يكتمل بعد

هذه الآلية خاصة بـ WireGuard. تشغيل خوادم L2TP/IPsec وSSTP، إعداد شهادات SSTP، الربط التلقائي بـ FreeRADIUS، وقياسات handshake/traffic المباشرة مراحل مستقلة لم تكتمل بعد.
