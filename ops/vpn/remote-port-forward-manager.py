#!/usr/bin/env python3
"""Root-only, narrowly scoped DNAT/SNAT rules for managed MikroTik endpoints."""
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

STATE = Path("/var/lib/rmp-remote-port-forward/active.json")


def iptables():
    path = shutil.which("iptables", path="/usr/sbin:/usr/bin:/sbin:/bin")
    if not path:
        raise RuntimeError("iptables is not installed")
    return path


def run(args):
    return subprocess.run(args, text=True, capture_output=True, timeout=12,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"})


def validate(data):
    expected = {"router_id", "vpn_ip", "server_ip", "server_network", "api_port", "winbox_port", "source_cidr"}
    if not isinstance(data, dict) or set(data) not in (expected, expected | {"winbox_enabled"}):
        raise ValueError("Invalid port-forward request fields")
    rid = data["router_id"]
    if not isinstance(rid, int) or isinstance(rid, bool) or not 1 <= rid <= 2147483647:
        raise ValueError("Invalid router id")
    if not all(isinstance(data.get(field), str) for field in ("vpn_ip", "server_ip", "server_network", "source_cidr")):
        raise ValueError("VPN, gateway, network, and source addresses must be strings")
    peer = ipaddress.ip_address(data["vpn_ip"])
    gateway = ipaddress.ip_address(data["server_ip"])
    network = ipaddress.ip_network(data["server_network"], strict=False)
    if (peer.version != 4 or gateway.version != 4 or network.version != 4
            or not network.is_private or network.prefixlen > 30
            or peer not in network or gateway not in network or peer == gateway):
        raise ValueError("VPN peer and gateway must be distinct IPv4 addresses inside the configured private VPN network")
    api_port = data["api_port"]
    winbox_port = data["winbox_port"]
    if not isinstance(api_port, int) or isinstance(api_port, bool) or not 20000 <= api_port <= 30000:
        raise ValueError("API port is outside the reserved range")
    if not isinstance(winbox_port, int) or isinstance(winbox_port, bool) or not 30001 <= winbox_port <= 40000:
        raise ValueError("Winbox port is outside the reserved range")
    if api_port == winbox_port:
        raise ValueError("Remote ports must be unique")
    if not isinstance(data.get("winbox_enabled", True), bool):
        raise ValueError("Winbox enabled flag must be boolean")
    source = ipaddress.ip_network(data["source_cidr"], strict=False)
    if source.version != 4 or source.prefixlen < 16 or not source.network_address.is_global:
        raise ValueError("Source allowlist must be a public IPv4 network /16 or narrower")
    return rid, str(peer), str(gateway), api_port, winbox_port, str(source)


def rules(data):
    rid, peer, gateway, api_port, winbox_port, source = validate(data)
    result = []
    endpoints = [("api", api_port, 8728)]
    if data.get("winbox_enabled", True):
        endpoints.append(("winbox", winbox_port, 8291))
    for label, external, internal in endpoints:
        token = f"RMP-REMOTE-{rid}-{label.upper()}"
        result.extend([
            ("nat", "PREROUTING", ["-s", source, "-p", "tcp", "--dport", str(external), "-m", "comment", "--comment", token, "-j", "DNAT", "--to-destination", f"{peer}:{internal}"], "insert"),
            ("filter", "FORWARD", ["-s", source, "-p", "tcp", "-d", peer, "--dport", str(internal), "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED", "-m", "comment", "--comment", token, "-j", "ACCEPT"], "insert"),
            ("nat", "POSTROUTING", ["-s", source, "-p", "tcp", "-d", peer, "--dport", str(internal), "-m", "comment", "--comment", token, "-j", "SNAT", "--to-source", gateway], "insert"),
            ("filter", "FORWARD", ["-p", "tcp", "-s", peer, "--sport", str(internal), "-d", gateway, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-m", "comment", "--comment", token + "-RETURN", "-j", "ACCEPT"], "insert"),
        ])
    return result


def load_state():
    try:
        value = json.loads(STATE.read_text(encoding="utf-8"))
        if not isinstance(value, list):
            raise ValueError("Invalid persisted forwarding state")
        normalized = []
        for item in value:
            if isinstance(item, dict) and "server_network" not in item:
                # Compatibility with the earlier RMP release that used this fixed pool.
                if item.get("server_ip") == "10.99.0.1":
                    item = {**item, "server_network": "10.99.0.0/16"}
                else:
                    raise ValueError("Persisted forwarding entry has no VPN network")
            normalized.append(item)
        return normalized
    except FileNotFoundError:
        return []


def save_state(entries):
    STATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".active.", dir=str(STATE.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(entries, stream, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, STATE)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def install_rules(planned):
    binary = iptables()
    if not os.path.exists("/proc/sys/net/ipv4/ip_forward"):
        raise RuntimeError("IPv4 forwarding sysctl is unavailable")
    with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as stream:
        if stream.read().strip() != "1":
            raise RuntimeError("IPv4 forwarding is disabled; enable it explicitly after reviewing host routing")
    completed = []
    try:
        for table, chain, args, _ in planned:
            check = run([binary, "-w", "5", "-t", table, "-C", chain, *args])
            if check.returncode == 0:
                continue
            add = run([binary, "-w", "5", "-t", table, "-I", chain, "1", *args])
            if add.returncode:
                raise RuntimeError("iptables rejected a managed forwarding rule")
            completed.append((table, chain, args))
    except Exception:
        for table, chain, args in reversed(completed):
            run([binary, "-w", "5", "-t", table, "-D", chain, *args])
        raise


def remove_rules(planned):
    binary = iptables()
    removed = 0
    for table, chain, args, _ in reversed(planned):
        while True:
            result = run([binary, "-w", "5", "-t", table, "-D", chain, *args])
            if result.returncode:
                break
            removed += 1
    return removed


def change(action, data):
    if action not in {"activate", "deactivate", "status"}:
        raise ValueError("Unsupported action")
    planned = rules(data)
    if action == "status":
        binary = iptables()
        present = [run([binary, "-w", "5", "-t", table, "-C", chain, *args]).returncode == 0
                   for table, chain, args, _ in planned]
        return {"active": bool(present) and all(present), "rules_present": sum(present), "rules_expected": len(present)}
    rid = str(validate(data)[0])
    if action == "activate":
        entries = load_state()
        previous = next((item for item in entries if str(item.get("router_id")) == rid), None)
        if previous is not None:
            remove_rules(rules(previous))
        try:
            install_rules(planned)
            updated = [item for item in entries if str(item.get("router_id")) != rid]
            updated.append(data)
            save_state(updated)
        except Exception:
            remove_rules(planned)
            if previous is not None:
                install_rules(rules(previous))
            raise
        return {"active": True, "rules_expected": len(planned)}
    removed = remove_rules(planned)
    entries = [item for item in load_state() if str(item.get("router_id")) != rid]
    try:
        save_state(entries)
    except Exception:
        install_rules(planned)
        raise
    return {"active": False, "rules_removed": removed, "rules_expected": len(planned)}


def restore_all():
    entries = load_state()
    restored = 0
    for item in entries:
        planned = rules(item)
        install_rules(planned)
        restored += 1
    return {"restored": restored}


def main():
    if os.geteuid() != 0:
        raise SystemExit("Must run as root")
    if len(sys.argv) != 2:
        raise SystemExit("Usage: rmp-remote-port-forward {activate|deactivate|status|restore}")
    action = sys.argv[1]
    if action == "restore":
        result = restore_all()
    else:
        request = json.load(sys.stdin)
        result = change(action, request)
    print(json.dumps({"success": True, **result}, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(json.dumps({"success": False, "error": str(exc)}, separators=(",", ":")))
        raise SystemExit(1)
