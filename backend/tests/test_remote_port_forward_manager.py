import importlib.util
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "ops" / "vpn" / "remote-port-forward-manager.py"
SPEC = importlib.util.spec_from_file_location("remote_port_forward_manager", MODULE_PATH)
manager = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(manager)


def valid_request():
    return {
        "router_id": 7,
        "vpn_ip": "10.99.4.8",
        "server_ip": "10.99.0.1",
        "api_port": 24567,
        "winbox_port": 34567,
    }


def test_remote_forward_rules_are_exact_and_scoped():
    planned = manager.rules(valid_request())
    assert len(planned) == 8
    joined = repr(planned)
    assert "10.99.4.8:8728" in joined
    assert "10.99.4.8:8291" in joined
    assert "10.99.0.1" in joined
    assert "24567" in joined
    assert "34567" in joined


def test_remote_forward_rejects_addresses_outside_vpn_pool():
    request = valid_request()
    request["vpn_ip"] = "192.0.2.10"
    try:
        manager.validate(request)
    except ValueError:
        pass
    else:
        raise AssertionError("non-VPN peer address was accepted")


def test_remote_forward_rejects_reserved_or_invalid_ports():
    request = valid_request()
    request["api_port"] = 8728
    try:
        manager.validate(request)
    except ValueError:
        pass
    else:
        raise AssertionError("unreserved API port was accepted")


def test_remote_forward_rejects_shell_like_router_id():
    request = valid_request()
    request["router_id"] = "7; reboot"
    try:
        manager.validate(request)
    except ValueError:
        pass
    else:
        raise AssertionError("non-integer router id was accepted")
