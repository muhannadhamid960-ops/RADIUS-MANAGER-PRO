#!/usr/bin/env python3
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("accel_manager", Path(__file__).with_name("accel-ppp-manager.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class AccelManagerTests(unittest.TestCase):
    def write_config(self, text):
        handle = tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8")
        handle.write(text)
        handle.close()
        os.chmod(handle.name, 0o600)
        self.addCleanup(lambda: Path(handle.name).unlink(missing_ok=True))
        return Path(handle.name)

    def test_requires_radius_and_mschapv2(self):
        config = self.write_config("[modules]\nl2tp\n")
        with patch.object(module, "CONFIG", config):
            with self.assertRaisesRegex(ValueError, "radius"):
                module.validate_config()

    def test_rejects_default_radius_secret(self):
        config = self.write_config("[modules]\nl2tp\nradius\nauth_mschap_v2\n[radius]\nserver=127.0.0.1,testing123\n[l2tp]\nport=1701\n")
        with patch.object(module, "CONFIG", config):
            with self.assertRaisesRegex(ValueError, "testing123"):
                module.validate_config()

    def test_accepts_l2tp_with_nondefault_radius_secret(self):
        config = self.write_config("[modules]\nl2tp\nradius\nauth_mschap_v2\n[radius]\nserver=127.0.0.1,a-strong-secret,auth-port=1812,acct-port=1813,req-limit=50\n[l2tp]\nport=1701\n")
        with patch.object(module, "CONFIG", config):
            self.assertEqual(module.validate_config()["protocols"], ["l2tp"])

    def test_rejects_insecure_file_permissions(self):
        config = self.write_config("[modules]\nl2tp\nradius\nauth_mschap_v2\n[radius]\nserver=127.0.0.1,a-strong-secret,auth-port=1812,acct-port=1813,req-limit=50\n[l2tp]\nport=1701\n")
        os.chmod(config, 0o644)
        with patch.object(module, "CONFIG", config):
            with self.assertRaisesRegex(ValueError, "0600"):
                module.validate_config()

    def test_accepts_strong_l2tp_ipsec_payload(self):
        config = "config setup\n    uniqueids=no\nconn rmp-l2tp\n    keyexchange=ikev1\n    authby=secret\n    type=transport\n    leftprotoport=17/1701\n    rightprotoport=17/1701\n    auto=add\n"
        self.assertTrue(module.validate_ipsec_payload(config, ': PSK "long-safe-secret-123"\n'))

    def test_rejects_ipsec_config_injection(self):
        config = "conn rmp-l2tp\nkeyexchange=ikev1\nauthby=secret\ntype=transport\nleftprotoport=17/1701\nrightprotoport=17/1701\nauto=add\n# injected\r"
        with self.assertRaisesRegex(ValueError, "قالب"):
            module.validate_ipsec_payload(config, ': PSK "long-safe-secret-123"\n')

    def test_rejects_multiline_ipsec_secret(self):
        config = "conn rmp-l2tp\nkeyexchange=ikev1\nauthby=secret\ntype=transport\nleftprotoport=17/1701\nrightprotoport=17/1701\nauto=add\n"
        with self.assertRaisesRegex(ValueError, "أسرار"):
            module.validate_ipsec_payload(config, ': PSK "secret"\n: RSA "bad"\n')

    def test_accepts_generated_l2tp_server_config(self):
        config = """[modules]
log_file
l2tp
auth_mschap_v2
radius
ippool

[core]
log-error=/var/log/accel-ppp/core.log
thread-count=4

[ppp]
verbose=1
min-mtu=1280
mtu=1400
mru=1400
ipv4=require
ipv6=deny
lcp-echo-interval=20
lcp-echo-timeout=120

[l2tp]
verbose=1
bind=0.0.0.0
port=1701
ip-pool=rmp_l2tp

[radius]
nas-identifier=radius-manager-pro
nas-ip-address=127.0.0.1
server=127.0.0.1,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,auth-port=1812,acct-port=1813,req-limit=50
acct-interim-interval=300

[ip-pool]
gw-ip-address=10.201.0.1
10.201.0.3-10.201.0.254,rmp_l2tp

[dns]
dns1=1.1.1.1
"""
        path = self.write_config(config)
        with patch.object(module, "CONFIG", path):
            self.assertEqual(module.validate_config()["protocols"], ["l2tp"])


if __name__ == "__main__":
    unittest.main()
