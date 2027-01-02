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
        config = self.write_config("[modules]\nl2tp\nradius\nauth_mschap_v2\n[radius]\nserver=127.0.0.1,a-strong-secret\n[l2tp]\nport=1701\n")
        with patch.object(module, "CONFIG", config):
            self.assertEqual(module.validate_config()["protocols"], ["l2tp"])

    def test_rejects_insecure_file_permissions(self):
        config = self.write_config("[modules]\nl2tp\nradius\nauth_mschap_v2\n[radius]\nserver=127.0.0.1,a-strong-secret\n[l2tp]\nport=1701\n")
        os.chmod(config, 0o644)
        with patch.object(module, "CONFIG", config):
            with self.assertRaisesRegex(ValueError, "0600"):
                module.validate_config()


if __name__ == "__main__":
    unittest.main()
