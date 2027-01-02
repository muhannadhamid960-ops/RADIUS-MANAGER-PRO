#!/usr/bin/env python3
"""Restricted root-owned Unix socket for ACCEL-PPP configuration and service control."""
import json
import os
import socket
import subprocess

SOCKET_FD = 3
HELPER = "/usr/local/sbin/rmp-vpn-accel-ppp"
MAX_REQUEST = 131072
ACTIONS = {"status", "protocols", "validate", "apply", "start", "stop", "restart", "ipsec-status", "ipsec-apply", "ipsec-start", "ipsec-stop", "ipsec-restart", "radius-restart"}


def strict_json_loads(raw):
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique_object)


def send(conn, data):
    conn.sendall((json.dumps(data, ensure_ascii=False) + "\n").encode("utf-8"))


def handle(conn):
    conn.settimeout(15)
    raw = bytearray()
    while len(raw) <= MAX_REQUEST:
        chunk = conn.recv(8192)
        if not chunk:
            break
        raw.extend(chunk)
        if b"\n" in chunk:
            break
    if len(raw) > MAX_REQUEST or b"\n" not in raw:
        send(conn, {"success": False, "error": "Invalid or oversized request"})
        return
    try:
        line, trailing = bytes(raw).split(b"\n", 1)
        if trailing.strip():
            raise ValueError("Trailing request data")
        request = strict_json_loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        send(conn, {"success": False, "error": "Invalid request"})
        return
    if not isinstance(request, dict) or set(request) - {"action", "config", "ipsec_config", "ipsec_secrets"}:
        send(conn, {"success": False, "error": "Unsupported request fields"})
        return
    action = request.get("action")
    if not isinstance(action, str) or action not in ACTIONS:
        send(conn, {"success": False, "error": "Unsupported action"})
        return
    expected_fields = {"apply": {"action", "config"}, "ipsec-apply": {"action", "ipsec_config", "ipsec_secrets"}}.get(action, {"action"})
    if set(request) != expected_fields:
        send(conn, {"success": False, "error": "Request fields do not match action"})
        return
    config = request.get("config")
    helper_input = None
    if action == "apply":
        if not isinstance(config, str) or not config.strip() or len(config.encode("utf-8")) > MAX_REQUEST - 1024:
            send(conn, {"success": False, "error": "Invalid ACCEL-PPP configuration"})
            return
        helper_input = config
    elif action == "ipsec-apply":
        ipsec_config, ipsec_secrets = request.get("ipsec_config"), request.get("ipsec_secrets")
        if not isinstance(ipsec_config, str) or not isinstance(ipsec_secrets, str):
            send(conn, {"success": False, "error": "Invalid IPsec configuration"})
            return
        helper_input = json.dumps({"config": ipsec_config, "secrets": ipsec_secrets})
    elif config is not None or request.get("ipsec_config") is not None or request.get("ipsec_secrets") is not None:
        send(conn, {"success": False, "error": "Configuration fields are only accepted for apply actions"})
        return
    try:
        result = subprocess.run(
            ["/usr/bin/python3", HELPER, action],
            input=helper_input,
            text=True, capture_output=True, timeout=100, check=False,
            env={"PATH": "/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        send(conn, {"success": False, "error": "ACCEL-PPP manager unavailable"})
        return
    if result.returncode:
        send(conn, {"success": False, "error": "ACCEL-PPP operation failed"})
        return
    send(conn, {"success": True, "output": (result.stdout or "").strip()})


def main():
    if os.geteuid() != 0:
        raise SystemExit("Must run as root")
    listener = socket.fromfd(SOCKET_FD, socket.AF_UNIX, socket.SOCK_STREAM)
    while True:
        conn, _ = listener.accept()
        with conn:
            try:
                handle(conn)
            except (TimeoutError, OSError):
                try:
                    send(conn, {"success": False, "error": "Request failed"})
                except OSError:
                    pass


if __name__ == "__main__":
    main()
