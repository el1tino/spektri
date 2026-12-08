"""A minimal DNS TXT lookup over the system resolver, stdlib only.

Used only for the scope proof record ``_spektri-scope.<domain>``. It sends one
recursive query to the first nameserver in ``/etc/resolv.conf`` and parses the
answer defensively: every malformed response raises :class:`ParseError`.
"""

from __future__ import annotations

import os
import socket
import struct
from collections.abc import Callable
from pathlib import Path

from spektri.core.errors import ParseError

TXT = 16
CLASS_IN = 1
MAX_POINTER_HOPS = 32

TxtResolver = Callable[[str], list[str]]


def build_query(name: str, qtype: int = TXT, query_id: int | None = None) -> bytes:
    qid = query_id if query_id is not None else int.from_bytes(os.urandom(2), "big")
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD set, one question
    qname = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna")
        if not 0 < len(raw) < 64:
            raise ValueError(f"invalid DNS label in {name!r}")
        qname += bytes([len(raw)]) + raw
    return header + qname + b"\x00" + struct.pack("!HH", qtype, CLASS_IN)


def _skip_name(buf: bytes, offset: int) -> int:
    """Return the offset just after a (possibly compressed) domain name."""
    hops = 0
    while True:
        if offset >= len(buf):
            raise ParseError("DNS name runs past end of message")
        length = buf[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(buf):
                raise ParseError("truncated DNS compression pointer")
            return offset + 2
        if length & 0xC0:
            raise ParseError("unsupported DNS label type")
        offset += 1 + length
        hops += 1
        if hops > 127:
            raise ParseError("DNS name too long")


def parse_txt_response(buf: bytes, query_id: int | None = None) -> tuple[list[str], bool]:
    """Parse a DNS response. Returns (TXT strings, truncated flag)."""
    if len(buf) < 12:
        raise ParseError("DNS response shorter than header")
    qid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", buf[:12])
    if query_id is not None and qid != query_id:
        raise ParseError("DNS response ID mismatch")
    if not flags & 0x8000:
        raise ParseError("DNS message is not a response")
    truncated = bool(flags & 0x0200)
    rcode = flags & 0x000F
    if rcode == 3:  # NXDOMAIN
        return [], truncated
    if rcode != 0:
        raise ParseError(f"DNS error rcode {rcode}")
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(buf, offset) + 4
    results: list[str] = []
    for _ in range(ancount):
        offset = _skip_name(buf, offset)
        if offset + 10 > len(buf):
            raise ParseError("truncated DNS resource record")
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", buf[offset : offset + 10])
        offset += 10
        rdata = buf[offset : offset + rdlength]
        if len(rdata) != rdlength:
            raise ParseError("truncated DNS rdata")
        offset += rdlength
        if rtype != TXT or rclass != CLASS_IN:
            continue
        parts: list[bytes] = []
        pos = 0
        while pos < len(rdata):
            seg_len = rdata[pos]
            seg = rdata[pos + 1 : pos + 1 + seg_len]
            if len(seg) != seg_len:
                raise ParseError("truncated TXT character-string")
            parts.append(seg)
            pos += 1 + seg_len
        results.append(b"".join(parts).decode("utf-8", errors="replace"))
    return results, truncated


def system_nameservers(resolv_conf: Path = Path("/etc/resolv.conf")) -> list[str]:
    servers: list[str] = []
    try:
        text = resolv_conf.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return servers
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            servers.append(fields[1])
    return servers


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ParseError("DNS TCP connection closed early")
        data += chunk
    return data


def lookup_txt(name: str, timeout: float = 3.0, nameserver: str | None = None) -> list[str]:
    """Look up TXT records for ``name``. Returns [] when none exist."""
    servers = [nameserver] if nameserver else system_nameservers()
    if not servers:
        raise OSError("no DNS nameserver configured (/etc/resolv.conf)")
    server = servers[0]
    qid = int.from_bytes(os.urandom(2), "big")
    query = build_query(name, TXT, qid)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(query, (server, 53))
        response, _ = sock.recvfrom(4096)
    records, truncated = parse_txt_response(response, qid)
    if not truncated:
        return records
    with socket.create_connection((server, 53), timeout=timeout) as tcp:
        tcp.sendall(struct.pack("!H", len(query)) + query)
        (length,) = struct.unpack("!H", _recv_exact(tcp, 2))
        records, _ = parse_txt_response(_recv_exact(tcp, length), qid)
    return records
