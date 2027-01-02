"""Asks a TLS server what it negotiates, without completing the connection or sending data.

The ClientHello offers a single group. A TLS 1.3 server that knows it answers with a HelloRetryRequest asking for its key;
one that does not, closes with an alert. That is enough to know if there is post-quantum key exchange, with any local OpenSSL.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass

MLKEM_GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
_CLASSIC = [0x001D, 0x0017, 0x0018]
_SIGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201]


@dataclass
class Tls:
    reachable: bool = False
    speaks_tls: bool = False
    tls13: bool = False
    post_quantum: str = ""
    legacy: str = ""  # TLS 1.0 or 1.1, if it accepts them


def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def client_hello(name: str, groups: list[int], *, legacy: bool = False) -> bytes:
    def u16s(values: list[int]) -> bytes:
        return struct.pack("!H", 2 * len(values)) + b"".join(struct.pack("!H", v) for v in values)

    ext = _ext(10, u16s(groups)) + _ext(13, u16s(_SIGS)) + _ext(11, b"\x01\x00")
    if any(c.isalpha() for c in name) and ":" not in name:
        host = name.encode("idna")
        ext = _ext(0, struct.pack("!HBH", len(host) + 3, 0, len(host)) + host) + ext
    if not legacy:
        ext += _ext(43, b"\x02\x03\x04") + _ext(51, b"\x00\x00")  # TLS 1.3 only, without any key: forces the server to choose
    ciphers = [0xC013, 0xC014, 0xC009, 0xC00A, 0x002F, 0x0035] if legacy else [0x1301, 0x1302, 0x1303]
    body = (b"\x03\x02" if legacy else b"\x03\x03") + os.urandom(32) + b"\x20" + os.urandom(32) + u16s(ciphers) + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    shake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(shake)) + shake


def _answer(host: str, port: int, hello: bytes, timeout: float) -> bytes:
    """First TLS record of the response; empty if it closes or does not speak TLS."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(hello)
        data = b""
        try:
            while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
                if data[0] not in (0x15, 0x16):
                    return b""
        except OSError:
            pass
        return data


def server_hello(data: bytes) -> tuple[int, int] | None:
    """(version, selected group) of a ServerHello, or None."""
    try:
        if data[0] != 0x16 or data[5] != 2:
            return None
        version, pos = int.from_bytes(data[9:11], "big"), 43
        pos += 1 + data[pos] + 3  # session, cipher and compression
        group, end = 0, pos + 2 + int.from_bytes(data[pos: pos + 2], "big")
        pos += 2
        while pos + 4 <= min(end, len(data)):
            kind, size = struct.unpack("!HH", data[pos: pos + 4])
            body = data[pos + 4: pos + 4 + size]
            if kind == 43:
                version = int.from_bytes(body[:2], "big")
            elif kind == 51:
                group = int.from_bytes(body[:2], "big")
            pos += 4 + size
        return version, group
    except IndexError:
        return None


def probe(host: str, port: int, timeout: float = 4.0) -> Tls:
    out = Tls()
    try:
        first = _answer(host, port, client_hello(host, list(MLKEM_GROUPS)), timeout)
        out.reachable = True
        if first[:1] not in (b"\x15", b"\x16"):
            return out
        out.speaks_tls = True
        if (hello := server_hello(first)) and hello[1] in MLKEM_GROUPS:
            out.tls13, out.post_quantum = True, MLKEM_GROUPS[hello[1]]
        else:
            classic = server_hello(_answer(host, port, client_hello(host, _CLASSIC), timeout))
            out.tls13 = bool(classic and classic[0] == 0x0304)
        old = server_hello(_answer(host, port, client_hello(host, _CLASSIC, legacy=True), timeout))
        out.legacy = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0300: "SSL 3.0"}.get(old[0], "") if old else ""
    except (OSError, UnicodeError):
        pass
    return out
