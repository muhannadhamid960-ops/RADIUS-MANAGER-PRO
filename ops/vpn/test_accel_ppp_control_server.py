#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "accel_control_server", Path(__file__).with_name("accel-ppp-control-server.py")
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class FakeConnection:
    def __init__(self, payload):
        self.payload = payload.encode("utf-8")
        self.response = b""

    def settimeout(self, _value):
        pass

    def recv(self, _size):
        payload, self.payload = self.payload, b""
        return payload

    def sendall(self, value):
        self.response += value


def test_ipsec_apply_socket_contract_translates_to_manager_payload():
    ipsec_config = "config setup\n\nconn rmp-l2tp\n"
    ipsec_secrets = ': PSK "long-safe-secret-123"\n'
    request = {
        "action": "ipsec-apply",
        "ipsec_config": ipsec_config,
        "ipsec_secrets": ipsec_secrets,
    }
    conn = FakeConnection(json.dumps(request) + "\n")
    with patch.object(module.subprocess, "run", return_value=SimpleNamespace(
        returncode=0, stdout="applied", stderr=""
    )) as run:
        module.handle(conn)
    assert run.call_args.kwargs["input"] == json.dumps({
        "config": ipsec_config, "secrets": ipsec_secrets
    })
    assert json.loads(conn.response)["success"] is True


def test_ipsec_apply_rejects_wrong_payload_field_names():
    conn = FakeConnection(json.dumps({
        "action": "ipsec-apply",
        "config": "not accepted at socket boundary",
        "secrets": "not accepted",
    }) + "\n")
    with patch.object(module.subprocess, "run") as run:
        module.handle(conn)
    assert run.call_count == 0
    assert json.loads(conn.response)["success"] is False


if __name__ == "__main__":
    test_ipsec_apply_socket_contract_translates_to_manager_payload()
    test_ipsec_apply_rejects_wrong_payload_field_names()
    print("ACCEL-PPP control-server tests passed")
