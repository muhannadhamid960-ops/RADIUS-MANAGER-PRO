#!/usr/bin/env python3
"""Root-only allowlisted socket bridge for remote MikroTik port forwarding."""
import json
import os
import socket
import subprocess

SOCKET_FD = 3
HELPER = "/usr/local/sbin/rmp-remote-port-forward"
MAX_REQUEST = 8192


def respond(conn, payload):
    conn.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode())


def handle(conn):
    conn.settimeout(10)
    raw = bytearray()
    while len(raw) <= MAX_REQUEST:
        part = conn.recv(4096)
        if not part:
            break
        raw.extend(part)
        if b"\n" in part:
            break
    if len(raw) > MAX_REQUEST or b"\n" not in raw:
        respond(conn, {"success": False, "error": "Invalid or oversized request"})
        return
    try:
        request = json.loads(bytes(raw).split(b"\n", 1)[0].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        respond(conn, {"success": False, "error": "Invalid request"})
        return
    if not isinstance(request, dict) or set(request) not in ({"action", "router_id", "vpn_ip", "server_ip", "api_port", "winbox_port", "source_cidr"}, {"action", "router_id", "vpn_ip", "server_ip", "server_network", "api_port", "winbox_port", "source_cidr"}):
        respond(conn, {"success": False, "error": "Unsupported request fields"})
        return
    action = request.get("action")
    if action not in {"activate", "deactivate", "status"}:
        respond(conn, {"success": False, "error": "Unsupported action"})
        return
    try:
        result = subprocess.run(
            [HELPER, action], input=json.dumps({k:v for k,v in request.items() if k != "action"}),
            text=True, capture_output=True, timeout=40, check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        respond(conn, {"success": False, "error": "Port-forward manager unavailable"})
        return
    try:
        payload = json.loads(result.stdout.strip() or "{}")
    except json.JSONDecodeError:
        payload = {"success": False, "error": "Invalid manager response"}
    if result.returncode != 0:
        payload["success"] = False
    respond(conn, payload)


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
                    respond(conn, {"success": False, "error": "Request timed out"})
                except OSError:
                    pass


if __name__ == "__main__":
    main()
