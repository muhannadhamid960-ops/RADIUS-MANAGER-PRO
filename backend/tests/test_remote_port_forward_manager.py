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
        "source_cidr": "8.8.8.8/32",
        "winbox_enabled": True,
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


def test_remote_forward_state_is_persisted_and_removed_atomically(tmp_path, monkeypatch):
    manager.STATE = tmp_path / "active.json"
    installed = []
    monkeypatch.setattr(manager, "install_rules", lambda planned: installed.append(planned))
    activated = manager.change("activate", valid_request())
    assert activated["active"] is True
    assert len(manager.load_state()) == 1
    assert len(installed) == 1

    monkeypatch.setattr(manager, "remove_rules", lambda planned: len(planned))
    deactivated = manager.change("deactivate", valid_request())
    assert deactivated["active"] is False
    assert manager.load_state() == []


def test_remote_forward_rejects_open_or_private_source_allowlists():
    for source in ("0.0.0.0/0", "10.0.0.0/8"):
        request = valid_request()
        request["source_cidr"] = source
        try:
            manager.validate(request)
        except ValueError:
            pass
        else:
            raise AssertionError("an unrestricted or private source allowlist was accepted")


def test_remote_forward_can_disable_only_winbox_rules():
    request = valid_request()
    request["winbox_enabled"] = False
    planned = manager.rules(request)
    assert len(planned) == 4
    joined = repr(planned)
    assert "24567" in joined and "8728" in joined
    assert "34567" not in joined and "8291" not in joined


def test_remote_forward_can_update_winbox_state_without_orphan_rules(tmp_path, monkeypatch):
    manager.STATE = tmp_path / "active.json"
    installed = []
    removed = []
    monkeypatch.setattr(manager, "install_rules", lambda planned: installed.append(planned))
    monkeypatch.setattr(manager, "remove_rules", lambda planned: removed.append(planned) or len(planned))
    manager.change("activate", valid_request())
    updated = valid_request()
    updated["winbox_enabled"] = False
    result = manager.change("activate", updated)
    assert result["active"] is True
    assert len(removed) == 1 and len(removed[0]) == 8
    assert len(installed) == 2 and len(installed[1]) == 4
    assert manager.load_state()[0]["winbox_enabled"] is False


def test_remote_forward_accepts_new_default_wireguard_pool():
    request = valid_request()
    request["vpn_ip"] = "10.254.254.8"
    request["server_ip"] = "10.254.254.1"
    planned = manager.rules(request)
    assert len(planned) == 8
    assert "10.254.254.8:8728" in repr(planned)
    assert "10.254.254.1" in repr(planned)


def test_remote_forward_rejects_peer_outside_gateway_subnet():
    request = valid_request()
    request["vpn_ip"] = "10.254.253.8"
    request["server_ip"] = "10.254.254.1"
    try:
        manager.validate(request)
    except ValueError:
        pass
    else:
        raise AssertionError("peer outside the gateway subnet was accepted")
