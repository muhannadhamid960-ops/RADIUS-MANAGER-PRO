#!/usr/bin/env python3
import importlib.util
import json
import pathlib
import socket
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


wireguard = load("wg_control", "wireguard-control-server.py")
accel = load("accel_control", "accel-ppp-control-server.py")


def send_request(module, payload):
    server, client = socket.socketpair()
    try:
        client.sendall(payload)
        client.shutdown(socket.SHUT_WR)
        module.handle(server)
        response = client.recv(8192)
        return json.loads(response.decode("utf-8"))
    finally:
        server.close()
        client.close()


class ControlSocketValidationTests(unittest.TestCase):
    def test_wireguard_rejects_duplicate_json_keys(self):
        with patch.object(wireguard.subprocess, "run") as run:
            result = send_request(wireguard, b'{"action":"status","action":"stop"}\\n')
        self.assertFalse(result["success"])
        run.assert_not_called()

    def test_wireguard_rejects_fields_not_allowed_for_action(self):
        with patch.object(wireguard.subprocess, "run") as run:
            result = send_request(wireguard, b'{"action":"status","config":"unexpected"}\\n')
        self.assertFalse(result["success"])
        run.assert_not_called()

    def test_accel_rejects_extra_fields_on_ipsec_apply(self):
        request = {"action": "ipsec-apply", "ipsec_config": "x", "ipsec_secrets": "y", "config": "ignored"}
        with patch.object(accel.subprocess, "run") as run:
            result = send_request(accel, (json.dumps(request) + "\\n").encode())
        self.assertFalse(result["success"])
        run.assert_not_called()

    def test_accel_rejects_non_string_action_without_crashing(self):
        with patch.object(accel.subprocess, "run") as run:
            result = send_request(accel, b'{"action":[]}\\n')
        self.assertFalse(result["success"])
        run.assert_not_called()

    def test_accel_rejects_duplicate_json_keys(self):
        with patch.object(accel.subprocess, "run") as run:
            result = send_request(accel, b'{"action":"status","action":"stop"}\\n')
        self.assertFalse(result["success"])
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
