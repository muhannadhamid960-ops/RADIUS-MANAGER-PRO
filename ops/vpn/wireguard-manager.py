#!/usr/bin/env python3
"""Restricted root-owned WireGuard service manager for RADIUS MANAGER PRO."""
import base64
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

CONFIG = Path("/etc/wireguard/wg0.conf")
UNIT = "wg-quick@wg0"
MAX_CONFIG = 65536


def run(args, *, check=True, capture=True):
    return subprocess.run(args, check=check, text=True, capture_output=capture,
                          timeout=45, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                           "LANG": "C", "LC_ALL": "C"})


def validate_key(value):
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError("WireGuard key is not valid base64") from exc
    if len(raw) != 32:
        raise ValueError("WireGuard keys must decode to 32 bytes")


def validate_config(data):
    if not data or len(data.encode()) > MAX_CONFIG:
        raise ValueError("Configuration is empty or too large")
    section = None
    seen_interface = 0
    interface_keys = set()
    peer_keys = set()
    peers = []
    allowed_interface = {"Address", "ListenPort", "PrivateKey", "MTU", "DNS"}
    allowed_peer = {"PublicKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"}
    for raw_line in data.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line == "[Interface]":
            if section is not None or seen_interface:
                raise ValueError("Exactly one Interface section is allowed")
            section = "interface"
            seen_interface += 1
            continue
        if line == "[Peer]":
            if not seen_interface:
                raise ValueError("Interface section must come first")
            section = "peer"
            peers.append({})
            continue
        if section is None or "=" not in line:
            raise ValueError("Invalid WireGuard configuration line")
        key, value = (part.strip() for part in line.split("=", 1))
        allowed = allowed_interface if section == "interface" else allowed_peer
        target = interface_keys if section == "interface" else peers[-1]
        if key not in allowed or key in target or not value:
            raise ValueError("Unsupported, duplicate, or empty WireGuard directive")
        if section == "interface":
            interface_keys.add(key)
        else:
            peers[-1][key] = value
        if section == "interface":
            if key == "Address":
                for item in value.split(","):
                    ipaddress.ip_interface(item.strip())
            elif key == "ListenPort" and not (value.isdigit() and 1 <= int(value) <= 65535):
                raise ValueError("Invalid listen port")
            elif key == "PrivateKey":
                validate_key(value)
            elif key == "MTU" and not (value.isdigit() and 576 <= int(value) <= 9000):
                raise ValueError("Invalid MTU")
            elif key == "DNS":
                for item in value.split(","):
                    ipaddress.ip_address(item.strip())
        else:
            peers[-1][key] = value
            if key == "PublicKey":
                validate_key(value)
            elif key == "AllowedIPs":
                for item in value.split(","):
                    ipaddress.ip_network(item.strip(), strict=False)
            elif key == "Endpoint":
                if not re.fullmatch(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}", value):
                    raise ValueError("Invalid peer endpoint")
                port = int(value.rsplit(":", 1)[1])
                if not 1 <= port <= 65535:
                    raise ValueError("Invalid peer endpoint port")
            elif key == "PersistentKeepalive" and not (value.isdigit() and 0 <= int(value) <= 65535):
                raise ValueError("Invalid persistent keepalive")
    if seen_interface != 1 or not {"Address", "ListenPort", "PrivateKey"}.issubset(interface_keys):
        raise ValueError("Interface requires Address, ListenPort, and PrivateKey")
    for peer in peers:
        if not {"PublicKey", "AllowedIPs"}.issubset(peer):
            raise ValueError("Every peer requires PublicKey and AllowedIPs")
    return True


def _sync_running_interface(config_path):
    stripped = run(["/usr/bin/wg-quick", "strip", str(config_path)]).stdout
    fd, stripped_path = tempfile.mkstemp(prefix=".wg0.sync.", dir="/run")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(stripped)
            stream.flush()
            os.fsync(stream.fileno())
        run(["/usr/bin/wg", "syncconf", "wg0", stripped_path])
    finally:
        if os.path.exists(stripped_path):
            os.unlink(stripped_path)


def apply_config():
    data = sys.stdin.read(MAX_CONFIG + 1)
    validate_config(data)
    CONFIG.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    old = CONFIG.read_bytes() if CONFIG.exists() else None
    was_active = run(["/usr/bin/systemctl", "is-active", UNIT], check=False).returncode == 0
    fd, temp_name = tempfile.mkstemp(prefix=".wg0.", dir=str(CONFIG.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(data.rstrip() + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        run(["/usr/bin/wg-quick", "strip", temp_name])
        os.replace(temp_name, CONFIG)
        try:
            if was_active:
                # wg syncconf updates peers and keys without taking wg0 down.
                _sync_running_interface(CONFIG)
            else:
                run(["/usr/bin/systemctl", "start", UNIT])
        except Exception:
            if old is None:
                CONFIG.unlink(missing_ok=True)
            else:
                restore_fd, restore_name = tempfile.mkstemp(prefix=".wg0.restore.", dir=str(CONFIG.parent))
                with os.fdopen(restore_fd, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(old)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(restore_name, CONFIG)
            if was_active and CONFIG.exists():
                _sync_running_interface(CONFIG)
            elif not was_active:
                run(["/usr/bin/systemctl", "stop", UNIT], check=False)
            raise
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
    print("WireGuard configuration applied in place; existing interface sessions were not restarted." if was_active
          else "WireGuard service started with the new configuration.")


def main():
    if os.geteuid() != 0:
        raise SystemExit("This helper must run as root.")
    if len(sys.argv) != 2 or sys.argv[1] not in {"status", "peers", "start", "stop", "restart", "apply"}:
        raise SystemExit("Usage: rmp-vpn-wireguard {status|start|stop|restart|apply}")
    action = sys.argv[1]
    if action == "apply":
        apply_config()
        return
    if action == "peers":
        result = run(["/usr/bin/wg", "show", "wg0", "dump"], check=False)
        peers = []
        if result.returncode == 0:
            for line in result.stdout.splitlines()[1:]:
                fields = line.split("\t")
                if len(fields) != 8:
                    continue
                public_key, _preshared_key, endpoint, allowed_ips, handshake, rx, tx, keepalive = fields
                if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", public_key):
                    continue
                peers.append({"public_key": public_key, "endpoint": endpoint,
                              "allowed_ips": allowed_ips,
                              "latest_handshake": int(handshake) if handshake.isdigit() else 0,
                              "rx_bytes": int(rx) if rx.isdigit() else 0,
                              "tx_bytes": int(tx) if tx.isdigit() else 0,
                              "persistent_keepalive": keepalive})
        print(json.dumps(peers, separators=(",", ":")))
        return
    if action == "status":
        result = run(["/usr/bin/systemctl", "is-active", UNIT], check=False)
        print(result.stdout.strip() or "inactive")
        return
    if action in {"start", "restart"} and not CONFIG.is_file():
        raise SystemExit("WireGuard configuration is not installed.")
    run(["/usr/bin/systemctl", action, UNIT])
    print("WireGuard " + action + " requested.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print("WireGuard manager error: " + str(exc), file=sys.stderr)
        raise SystemExit(1)
