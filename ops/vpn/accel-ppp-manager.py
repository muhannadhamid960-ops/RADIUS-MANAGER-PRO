#!/usr/bin/env python3
"""Guarded ACCEL-PPP service controller for RADIUS MANAGER PRO."""
import configparser
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CONFIG = Path("/etc/accel-ppp.conf")
UNIT = "rmp-accel-ppp-daemon.service"
ALLOWED = {"status", "protocols", "validate", "prestart", "apply", "start", "stop", "restart", "ipsec-status", "ipsec-apply", "ipsec-start", "ipsec-stop", "ipsec-restart", "radius-restart"}


def run(args, check=True):
    return subprocess.run(args, check=check, text=True, capture_output=True,
                          timeout=45, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                           "LANG": "C", "LC_ALL": "C"})


def validate_config():
    if not CONFIG.is_file():
        raise ValueError("ملف /etc/accel-ppp.conf غير موجود؛ لم يتم إنشاء إعدادات VPN بعد.")
    if CONFIG.stat().st_mode & 0o077:
        raise ValueError("صلاحيات ملف إعداد ACCEL-PPP يجب أن تكون 0600 أو أكثر تقييداً.")
    parser = configparser.ConfigParser(interpolation=None, strict=True, allow_no_value=True, delimiters=("=",))
    parser.optionxform = str
    try:
        with CONFIG.open(encoding="utf-8") as stream:
            parser.read_file(stream)
    except (OSError, configparser.Error) as exc:
        raise ValueError("تعذر تحليل ملف ACCEL-PPP: " + str(exc))
    allowed_sections = {"modules", "core", "ppp", "radius", "l2tp", "sstp", "ip-pool", "dns"}
    unknown_sections = set(parser.sections()) - allowed_sections
    if unknown_sections:
        raise ValueError("أقسام ACCEL-PPP غير مسموحة: " + ",".join(sorted(unknown_sections)))
    allowed_keys = {
        "core": {"log-error", "thread-count"},
        "ppp": {"verbose", "min-mtu", "mtu", "mru", "ipv4", "ipv6", "lcp-echo-interval", "lcp-echo-timeout"},
        "radius": {"nas-identifier", "nas-ip-address", "server", "acct-interim-interval"},
        "l2tp": {"verbose", "bind", "port", "ip-pool"},
        "sstp": {"verbose", "bind", "port", "ip-pool", "ssl-protocol", "accept", "ssl-pemfile", "ssl-keyfile", "host-name"},
        "ip-pool": {"gw-ip-address"},
        "dns": {"dns1", "dns2"},
    }
    for section_name, allowed in allowed_keys.items():
        if parser.has_section(section_name):
            extras = set(parser.options(section_name)) - allowed
            if section_name == "ip-pool":
                extras = {x for x in extras if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}(?:\.\d{1,3}){3},rmp_(?:l2tp|sstp)", x)}
            if extras:
                raise ValueError("خيارات غير مسموحة في [" + section_name + "]: " + ",".join(sorted(extras)))
    modules = set(parser.options("modules")) if parser.has_section("modules") else set()
    allowed_modules = {"log_file", "radius", "auth_mschap_v2", "l2tp", "sstp", "ippool"}
    if modules - allowed_modules:
        raise ValueError("وحدات ACCEL-PPP غير مسموحة: " + ",".join(sorted(modules - allowed_modules)))
    if "modules" not in parser or "radius" not in modules:
        raise ValueError("قسم [modules] يجب أن يحمّل وحدة radius.")
    if "radius" not in parser or not parser.get("radius", "server", fallback="").strip():
        raise ValueError("يجب ضبط [radius] server بعنوان FreeRADIUS وسر مشترك.")
    server = parser.get("radius", "server").strip()
    if "testing123" in server:
        raise ValueError("يُمنع استخدام سر FreeRADIUS الافتراضي testing123 في إعداد الإنتاج.")
    if not re.fullmatch(r"127\.0\.0\.1,[A-Za-z0-9._-]{16,128},auth-port=1812,acct-port=1813,req-limit=50", server):
        raise ValueError("إعداد خادم RADIUS يجب أن يستخدم localhost والسر القوي والمنفذين 1812/1813 المحددين.")
    protocols = []
    for name in ("l2tp", "sstp"):
        if parser.has_section(name):
            protocols.append(name)
    if not protocols:
        raise ValueError("يجب تفعيل قسم [l2tp] أو [sstp] واحد على الأقل.")
    if "auth_mschap_v2" not in modules:
        raise ValueError("يجب تحميل auth_mschap_v2 لمصادقة MikroTik.")
    for name in protocols:
        section = parser[name]
        port = section.get("port", "1701" if name == "l2tp" else "443")
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ValueError("منفذ " + name + " غير صالح.")
        bind = section.get("bind", "").strip()
        if bind:
            try:
                ipaddress.ip_address(bind)
            except ValueError:
                raise ValueError("عنوان bind في " + name + " يجب أن يكون IP.")
        if name == "sstp":
            pem = section.get("ssl-pemfile", "").strip()
            key = section.get("ssl-keyfile", "").strip()
            if not pem or not key:
                raise ValueError("SSTP يتطلب ssl-pemfile و ssl-keyfile موجودين فعلياً.")
            allowed_cert_roots = (Path("/etc/ssl").resolve(), Path("/etc/letsencrypt").resolve())
            resolved_paths = []
            for label, value in (("ssl-pemfile", pem), ("ssl-keyfile", key)):
                candidate = Path(value)
                if not candidate.is_absolute():
                    raise ValueError(label + " يجب أن يستخدم مساراً مطلقاً.")
                try:
                    resolved = candidate.resolve(strict=True)
                except OSError:
                    raise ValueError(label + " غير موجود أو يتعذر الوصول إليه.")
                if not resolved.is_file() or not any(resolved == root or root in resolved.parents for root in allowed_cert_roots):
                    raise ValueError(label + " يجب أن يكون ملفاً داخل /etc/ssl أو /etc/letsencrypt.")
                resolved_paths.append((label, resolved))
            key_path = resolved_paths[1][1]
            if key_path.stat().st_mode & 0o077:
                raise ValueError("ملف مفتاح SSTP الخاص يجب ألا يكون مقروءاً أو قابلاً للكتابة للمجموعة أو الآخرين.")
            if "tls1.2" not in section.get("ssl-protocol", "tls1.2,tls1.3"):
                raise ValueError("يجب تفعيل TLS 1.2 أو أحدث لشهادة SSTP.")
    return {"valid": True, "protocols": protocols, "radius_server_configured": True}


def atomic_secret_file(path, content):
    fd, temp_name = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent), text=True)
    temp_path = Path(temp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
        os.chmod(path, 0o600)
    finally:
        temp_path.unlink(missing_ok=True)


def validate_ipsec_payload(config, secrets):
    expected = [
        "config setup", "    uniqueids=no", "", "conn rmp-l2tp",
        "    keyexchange=ikev1", "    authby=secret", "    type=transport",
        "    left=%defaultroute", "    leftprotoport=17/1701", "    right=%any",
        "    rightprotoport=17/1701",
        "    ike=aes256-sha256-modp2048,aes128-sha256-modp2048,aes256-sha1-modp1024,aes128-sha1-modp1024!",
        "    esp=aes256-sha256,aes128-sha256,aes256-sha1,aes128-sha1!", "    dpddelay=30s",
        "    dpdtimeout=120s", "    dpdaction=clear", "    rekey=no", "    auto=add"
    ]
    if not isinstance(config, str) or len(config) > 16000 or config.splitlines() != expected:
        raise ValueError("إعداد L2TP/IPsec لا يطابق القالب الآمن المتوقع.")
    if not isinstance(secrets, str) or not re.fullmatch(r': PSK "[A-Za-z0-9._!@#$%^&*()+,=-]{16,128}"\n?', secrets):
        raise ValueError("ملف أسرار IPsec غير صالح.")
    return True


def handle_ipsec(action):
    unit = "strongswan-starter.service"
    if action == "ipsec-status":
        result = run(["/usr/bin/systemctl", "is-active", unit], check=False)
        print(result.stdout.strip() or "inactive")
        return
    if action == "ipsec-apply":
        try:
            payload = __import__("json").loads(sys.stdin.read(32769))
        except (ValueError, __import__("json").JSONDecodeError):
            raise ValueError("بيانات إعداد IPsec غير صالحة.")
        if not isinstance(payload, dict) or set(payload) != {"config", "secrets"}:
            raise ValueError("حقول إعداد IPsec غير مكتملة.")
        config, secrets = payload["config"], payload["secrets"]
        validate_ipsec_payload(config, secrets)
        atomic_secret_file(Path("/etc/ipsec.conf"), config)
        atomic_secret_file(Path("/etc/ipsec.secrets"), secrets)
        print("L2TP/IPsec configuration files applied with root-only permissions.")
        return
    if action in {"ipsec-start", "ipsec-restart"}:
        if not Path("/etc/ipsec.conf").is_file() or not Path("/etc/ipsec.secrets").is_file():
            raise ValueError("يجب تطبيق إعدادات L2TP/IPsec أولاً.")
        if Path("/etc/ipsec.secrets").stat().st_mode & 0o077:
            raise ValueError("صلاحيات /etc/ipsec.secrets يجب أن تكون 0600.")
    if action == "ipsec-start":
        run(["/usr/bin/systemctl", "enable", "--now", unit])
        print("strongSwan enabled and started.")
        return
    command = {"ipsec-stop": "stop", "ipsec-restart": "restart"}[action]
    run(["/usr/bin/systemctl", command, unit])
    print("strongSwan " + command + " requested.")


def main():
    if os.geteuid() != 0:
        raise SystemExit("This manager must run as root.")
    if len(sys.argv) != 2 or sys.argv[1] not in ALLOWED:
        raise SystemExit("Usage: rmp-vpn-accel-ppp {status|validate|apply|start|stop|restart|ipsec-status|ipsec-apply|ipsec-start|ipsec-stop|ipsec-restart}")
    action = sys.argv[1]
    if action == "radius-restart":
        run(["/usr/bin/systemctl", "restart", "freeradius.service"])
        print("FreeRADIUS restarted to load SQL NAS clients.")
        return
    if action.startswith("ipsec-"):
        handle_ipsec(action)
        return
    if action == "protocols":
        if not CONFIG.is_file():
            print("[]")
        else:
            report = validate_config()
            print(__import__("json").dumps(report["protocols"]))
        return
    if action == "prestart":
        report = validate_config()
        if "l2tp" in report["protocols"]:
            ipsec = run(["/usr/bin/systemctl", "is-active", "strongswan-starter.service"], check=False)
            if ipsec.stdout.strip() != "active":
                raise ValueError("strongSwan يجب أن يكون نشطاً قبل تشغيل ACCEL-PPP مع L2TP.")
        print("ACCEL-PPP pre-start validation passed.")
        return
    if action == "status":
        result = run(["/usr/bin/systemctl", "is-active", UNIT], check=False)
        print(result.stdout.strip() or "inactive")
        return
    if action == "apply":
        raw = sys.stdin.read(131073)
        if not raw or len(raw.encode("utf-8")) > 131072:
            raise ValueError("إعداد ACCEL-PPP فارغ أو يتجاوز الحجم المسموح.")
        fd, temp_name = tempfile.mkstemp(prefix=".accel-ppp.", dir=str(CONFIG.parent), text=True)
        temp_path = Path(temp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            original = CONFIG
            globals()["CONFIG"] = temp_path
            try:
                report = validate_config()
            finally:
                globals()["CONFIG"] = original
            os.replace(temp_path, CONFIG)
            os.chmod(CONFIG, 0o600)
            print("ACCEL-PPP configuration applied and validated: " + ",".join(report["protocols"]))
        finally:
            temp_path.unlink(missing_ok=True)
        return
    if action in {"validate", "start", "restart"}:
        if not shutil.which("accel-pppd"):
            raise ValueError("ACCEL-PPP غير مثبت.")
        report = validate_config()
        if action == "validate":
            print("Configuration validated: " + ",".join(report["protocols"]))
            return
    if action == "start":
        run(["/usr/bin/systemctl", "enable", "--now", UNIT])
        print("ACCEL-PPP enabled and started.")
    else:
        run(["/usr/bin/systemctl", action, UNIT])
        print("ACCEL-PPP " + action + " requested.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print("ACCEL-PPP manager error: " + str(exc), file=sys.stderr)
        raise SystemExit(1)
