#!/usr/bin/env python3
"""Root-only, allowlisted Unix-socket bridge to the WireGuard manager."""
import json
import os
import socket
import subprocess
import sys

SOCKET_FD = 3
HELPER = "/usr/local/sbin/rmp-vpn-wireguard"
MAX_REQUEST = 131072


def strict_json_loads(raw):
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique_object)


def response(conn, payload):
    conn.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode())


def handle(conn):
    conn.settimeout(10)
    raw = bytearray()
    while len(raw) <= MAX_REQUEST:
        chunk = conn.recv(8192)
        if not chunk:
            break
        raw.extend(chunk)
        if b"\n" in chunk:
            break
    if len(raw) > MAX_REQUEST or b"\n" not in raw:
        response(conn, {"success": False, "error": "Invalid or oversized request"})
        return
    try:
        line, trailing = bytes(raw).split(b"\n", 1)
        if trailing.strip():
            raise ValueError("Trailing request data")
        request = strict_json_loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        response(conn, {"success": False, "error": "Invalid request"})
        return
    if not isinstance(request, dict) or set(request) - {"action", "config"}:
        response(conn, {"success": False, "error": "Unsupported request fields"})
        return
    action = request.get("action")
    if not isinstance(action, str) or action not in {"status", "peers", "start", "stop", "restart", "apply"}:
        response(conn, {"success": False, "error": "Unsupported action"})
        return
    expected_fields = {"action", "config"} if action == "apply" else {"action"}
    if set(request) != expected_fields:
        response(conn, {"success": False, "error": "Request fields do not match action"})
        return
    if action == "apply":
        config = request.get("config")
        if not isinstance(config, str) or not config or len(config.encode()) > 65536:
            response(conn, {"success": False, "error": "Invalid WireGuard config"})
            return
    else:
        if "config" in request:
            response(conn, {"success": False, "error": "Config is only accepted for apply"})
            return
        config = None
    try:
        result = subprocess.run(
            ["/usr/bin/python3", HELPER, action],
            input=config, text=True, capture_output=True, timeout=100, check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        response(conn, {"success": False, "error": "WireGuard manager unavailable"})
        return
    if result.returncode:
        response(conn, {"success": False, "error": "WireGuard operation failed"})
        return
    output = (result.stdout or "").strip()
    response(conn, {"success": True, "output": output})


def main():
    if os.geteuid() != 0:
        raise SystemExit("Must run as root")
    listener = socket.fromfd(SOCKET_FD, socket.AF_UNIX, socket.SOCK_STREAM)
    while True:
        conn, _ = listener.accept()
        with conn:
            try:
                handle(conn)
            except TimeoutError:
                try:
                    response(conn, {"success": False, "error": "Request timed out"})
                except OSError:
                    pass


if __name__ == "__main__":
    main()
