#!/usr/bin/env python3
"""Validation tests for the remote port-forward manager."""
import importlib.util
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("remote_port_forward_manager", Path(__file__).with_name("remote-port-forward-manager.py"))
manager = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(manager)

BASE = {
    "router_id": 7,
    "vpn_ip": "10.254.10.20",
    "server_ip": "10.254.10.1",
    "server_network": "10.254.10.0/23",
    "api_port": 22007,
    "winbox_port": 32007,
    "source_cidr": "198.51.100.0/24",
    "winbox_enabled": True,
}


def test_custom_saved_pool_is_used_instead_of_assumed_slash24():
    result = manager.validate(BASE)
    assert result[1:3] == ("10.254.10.20", "10.254.10.1")
    assert manager.rules(BASE)


def test_peer_outside_saved_pool_is_rejected():
    invalid = {**BASE, "vpn_ip": "10.254.12.20"}
    try:
        manager.validate(invalid)
    except ValueError as exc:
        assert "outside the managed VPN network" in str(exc)
    else:
        raise AssertionError("peer outside saved pool was accepted")


def test_gateway_outside_saved_pool_is_rejected():
    invalid = {**BASE, "server_ip": "10.254.12.1"}
    try:
        manager.validate(invalid)
    except ValueError as exc:
        assert "outside the managed VPN network" in str(exc)
    else:
        raise AssertionError("gateway outside saved pool was accepted")


def test_legacy_saved_state_without_network_remains_supported():
    legacy = {key: value for key, value in BASE.items() if key != "server_network"}
    legacy["vpn_ip"] = "10.99.4.20"
    legacy["server_ip"] = "10.99.0.1"
    assert manager.validate(legacy)[1:3] == ("10.99.4.20", "10.99.0.1")


if __name__ == "__main__":
    for test_case in (test_custom_saved_pool_is_used_instead_of_assumed_slash24,
                      test_peer_outside_saved_pool_is_rejected,
                      test_gateway_outside_saved_pool_is_rejected,
                      test_legacy_saved_state_without_network_remains_supported):
        test_case()
    print("remote port-forward manager tests passed")
