#!/usr/bin/env python3
import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).with_name("wireguard-manager.py")
spec = importlib.util.spec_from_file_location("wg_manager", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


class WireGuardConfigValidationTests(unittest.TestCase):
    def test_valid_config(self):
        config = f"""[Interface]
Address = 10.200.0.1/24
ListenPort = 51820
PrivateKey = {KEY}
MTU = 1420

[Peer]
PublicKey = {KEY}
AllowedIPs = 10.200.0.2/32
"""
        self.assertTrue(module.validate_config(config))

    def test_rejects_shell_hook_directive(self):
        config = f"""[Interface]
Address = 10.200.0.1/24
ListenPort = 51820
PrivateKey = {KEY}
PostUp = touch /tmp/pwned
"""
        with self.assertRaises(ValueError):
            module.validate_config(config)

    def test_rejects_invalid_key(self):
        config = """[Interface]
Address = 10.200.0.1/24
ListenPort = 51820
PrivateKey = not-a-key
"""
        with self.assertRaises(ValueError):
            module.validate_config(config)

    def test_rejects_peer_without_allowed_ips(self):
        config = f"""[Interface]
Address = 10.200.0.1/24
ListenPort = 51820
PrivateKey = {KEY}
[Peer]
PublicKey = {KEY}
"""
        with self.assertRaises(ValueError):
            module.validate_config(config)


    def test_rejects_duplicate_peer_directives(self):
        config = f"""[Interface]
Address = 10.200.0.1/24
ListenPort = 51820
PrivateKey = {KEY}
[Peer]
PublicKey = {KEY}
PublicKey = {KEY}
AllowedIPs = 10.200.0.2/32
"""
        with self.assertRaises(ValueError):
            module.validate_config(config)


if __name__ == "__main__":
    unittest.main()

        config = f"""[Interface]
Address = 10.200.0.1/24
ListenPort = 51820
PrivateKey = {KEY}
[Peer]
PublicKey = {KEY}
PublicKey = {KEY}
AllowedIPs = 10.200.0.2/32
"""
        with self.assertRaises(ValueError):
            module.validate_config(config)
