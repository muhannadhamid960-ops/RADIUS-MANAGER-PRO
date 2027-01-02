"""Synchronous RouterOS API client over a private VPN address.

Implements the native RouterOS API sentence framing and legacy challenge login;
no fabricated device state or external API dependency is used.
"""
from __future__ import annotations

import hashlib
import socket
from typing import Any


class RouterOSAPIError(RuntimeError):
    pass


def encode_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("negative RouterOS word length")
    if length < 0x80:
        return bytes((length,))
    if length < 0x4000:
        value = length | 0x8000
        return bytes((value >> 8, value & 0xFF))
    if length < 0x200000:
        value = length | 0xC00000
        return bytes(((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF))
    if length < 0x10000000:
        value = length | 0xE0000000
        return bytes(((value >> 24) & 0xFF, (value >> 16) & 0xFF,
                      (value >> 8) & 0xFF, value & 0xFF))
    if length <= 0xFFFFFFFF:
        return b"\\xf0" + length.to_bytes(4, "big")
    raise ValueError("RouterOS word is too large")


def decode_length(sock: socket.socket) -> int:
    first = sock.recv(1)
    if not first:
        raise RouterOSAPIError("RouterOS closed the connection unexpectedly")
    value = first[0]
    if value < 0x80:
        return value
    if value < 0xC0:
        tail = _recv_exact(sock, 1)
        return ((value & 0x3F) << 8) | tail[0]
    if value < 0xE0:
        tail = _recv_exact(sock, 2)
        return ((value & 0x1F) << 16) | int.from_bytes(tail, "big")
    if value < 0xF0:
        tail = _recv_exact(sock, 3)
        return ((value & 0x0F) << 24) | int.from_bytes(tail, "big")
    if value == 0xF0:
        return int.from_bytes(_recv_exact(sock, 4), "big")
    raise RouterOSAPIError("Unsupported RouterOS length prefix")


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        chunk = sock.recv(count - len(chunks))
        if not chunk:
            raise RouterOSAPIError("RouterOS closed a partial API word")
        chunks.extend(chunk)
    return bytes(chunks)


def encode_word(value: str) -> bytes:
    raw = value.encode("utf-8")
    return encode_length(len(raw)) + raw


def write_sentence(sock: socket.socket, words: list[str]) -> None:
    sock.sendall(b"".join(encode_word(word) for word in words) + b"\\x00")


def read_sentence(sock: socket.socket) -> list[str]:
    words = []
    while True:
        length = decode_length(sock)
        if length == 0:
            return words
        words.append(_recv_exact(sock, length).decode("utf-8", errors="replace"))


def parse_sentence(words: list[str]) -> tuple[str, dict[str, str]]:
    if not words:
        raise RouterOSAPIError("RouterOS returned an empty API sentence")
    kind = words[0]
    attributes = {}
    for word in words[1:]:
        if word.startswith("=") and "=" in word[1:]:
            key, value = word[1:].split("=", 1)
            attributes[key] = value
    return kind, attributes


class RouterOSAPI:
    def __init__(self, host: str, username: str, password: str,
                 port: int = 8728, timeout: float = 5.0):
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.timeout = timeout

    def _read_reply(self, sock: socket.socket) -> list[dict[str, str]]:
        records = []
        while True:
            kind, attributes = parse_sentence(read_sentence(sock))
            if kind == "!re":
                records.append(attributes)
            elif kind == "!trap":
                raise RouterOSAPIError(attributes.get("message", "RouterOS API trap"))
            elif kind == "!fatal":
                raise RouterOSAPIError(attributes.get("message", "RouterOS API fatal error"))
            elif kind == "!done":
                if attributes:
                    records.append({"__done__": "true", **attributes})
                return records
            else:
                raise RouterOSAPIError("Unexpected RouterOS API response: " + kind)

    def _login(self, sock: socket.socket) -> None:
        write_sentence(sock, ["/login", "=name=" + self.username,
                              "=password=" + self.password])
        reply = self._read_reply(sock)
        # RouterOS v6 may require the legacy MD5 challenge/response.
        challenge = next((item.get("ret") for item in reply if item.get("ret")), None)
        if challenge:
            try:
                challenge_bytes = bytes.fromhex(challenge)
            except ValueError as exc:
                raise RouterOSAPIError("Invalid RouterOS login challenge") from exc
            digest = hashlib.md5(b"\\x00" + self.password.encode() + challenge_bytes).hexdigest()
            write_sentence(sock, ["/login", "=name=" + self.username,
                                  "=response=00" + digest])
            self._read_reply(sock)

    def command(self, path: str) -> list[dict[str, str]]:
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            self._login(sock)
            write_sentence(sock, [path])
            return self._read_reply(sock)

    def live_snapshot(self) -> dict[str, Any]:
        resource = self.command("/system/resource/print")
        board = self.command("/system/routerboard/print")
        interfaces = self.command("/interface/print")
        ppp = self.command("/ppp/active/print")
        hotspot = self.command("/ip/hotspot/active/print")
        if not resource:
            raise RouterOSAPIError("RouterOS did not return system resource information")
        return {
            "resource": resource[0],
            "routerboard": board[0] if board else {},
            "interfaces": interfaces,
            "active_ppp": ppp,
            "active_hotspot": hotspot,
        }
