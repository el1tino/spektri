"""SSH banner and SSH_MSG_KEXINIT parsing (RFC 4253), spec 4.4.

Spektri sends its own banner, reads the server's banner and plaintext KEXINIT, and
disconnects. No key exchange and no authentication take place.
"""

from __future__ import annotations

import asyncio
import re
import struct
from dataclasses import dataclass

from spektri.core.errors import ParseError

SSH_MSG_KEXINIT = 20
SSH_MSG_IGNORE, SSH_MSG_DEBUG, SSH_MSG_DISCONNECT = 2, 4, 1
MAX_BANNER_LINE = 255
MAX_PRE_BANNER_LINES = 20
MAX_PACKET = 35000
NAME_LISTS = (
    "kex_algorithms",
    "server_host_key_algorithms",
    "encryption_client_to_server",
    "encryption_server_to_client",
    "mac_client_to_server",
    "mac_server_to_client",
    "compression_client_to_server",
    "compression_server_to_client",
    "languages_client_to_server",
    "languages_server_to_client",
)
# Pseudo-algorithms that signal extensions rather than real key exchanges.
PSEUDO_KEX = {
    "ext-info-s",
    "ext-info-c",
    "kex-strict-s-v00@openssh.com",
    "kex-strict-c-v00@openssh.com",
}

_SOFTWARE = re.compile(
    r"^(?P<product>[A-Za-z][A-Za-z0-9.+-]*?)[_-](?P<version>[0-9][0-9A-Za-z.+~-]*)"
)


@dataclass(frozen=True)
class Banner:
    raw: str
    proto_version: str
    software: str
    comments: str
    product: str | None
    version: str | None


@dataclass(frozen=True)
class KexInit:
    kex_algorithms: tuple[str, ...]
    server_host_key_algorithms: tuple[str, ...]
    encryption_client_to_server: tuple[str, ...]
    encryption_server_to_client: tuple[str, ...]
    mac_client_to_server: tuple[str, ...]
    mac_server_to_client: tuple[str, ...]
    compression_client_to_server: tuple[str, ...]
    compression_server_to_client: tuple[str, ...]
    languages_client_to_server: tuple[str, ...]
    languages_server_to_client: tuple[str, ...]
    first_kex_packet_follows: bool

    @property
    def real_kex(self) -> tuple[str, ...]:
        return tuple(k for k in self.kex_algorithms if k not in PSEUDO_KEX)


def parse_banner(line: str) -> Banner:
    if not line.startswith("SSH-"):
        raise ParseError("not an SSH identification string")
    parts = line.split("-", 2)
    if len(parts) < 3 or not parts[2]:
        raise ParseError("malformed SSH identification string")
    proto = parts[1]
    software, _, comments = parts[2].partition(" ")
    product = version = None
    match = _SOFTWARE.match(software)
    if match:
        product = match.group("product").lower()
        version = match.group("version")
    return Banner(line, proto, software, comments, product, version)


async def read_banner(reader: asyncio.StreamReader, timeout: float) -> Banner:
    for _ in range(MAX_PRE_BANNER_LINES + 1):
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\n"), timeout)
        except asyncio.IncompleteReadError as exc:
            raise ParseError("connection closed before the SSH banner") from exc
        except asyncio.LimitOverrunError as exc:
            raise ParseError("SSH banner line too long") from exc
        if len(raw) > MAX_BANNER_LINE + 2:
            raise ParseError("SSH banner line too long")
        line = raw.rstrip(b"\r\n").decode("ascii", errors="replace")
        if line.startswith("SSH-"):
            return parse_banner(line)
    raise ParseError("no SSH banner after pre-banner lines")


def _name_list(payload: bytes, pos: int) -> tuple[tuple[str, ...], int]:
    if pos + 4 > len(payload):
        raise ParseError("truncated name-list length")
    (length,) = struct.unpack("!I", payload[pos : pos + 4])
    pos += 4
    if pos + length > len(payload):
        raise ParseError("name-list overruns packet")
    raw = payload[pos : pos + length]
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ParseError("name-list is not ASCII") from exc
    names = tuple(n for n in text.split(",") if n)
    return names, pos + length


def parse_kexinit(payload: bytes) -> KexInit:
    """Parse a KEXINIT payload (starting with the message number)."""
    if len(payload) < 17 or payload[0] != SSH_MSG_KEXINIT:
        raise ParseError("not an SSH_MSG_KEXINIT")
    pos = 17  # message number + 16-byte cookie
    lists: list[tuple[str, ...]] = []
    for _ in NAME_LISTS:
        names, pos = _name_list(payload, pos)
        lists.append(names)
    if pos + 5 > len(payload):
        raise ParseError("truncated KEXINIT trailer")
    first_follows = payload[pos] != 0
    (kex, host_keys, enc_cs, enc_sc, mac_cs, mac_sc, comp_cs, comp_sc, lang_cs, lang_sc) = lists
    return KexInit(
        kex,
        host_keys,
        enc_cs,
        enc_sc,
        mac_cs,
        mac_sc,
        comp_cs,
        comp_sc,
        lang_cs,
        lang_sc,
        first_follows,
    )


async def read_packet(reader: asyncio.StreamReader, timeout: float) -> bytes:
    """Read one unencrypted binary packet and return its payload."""
    try:
        header = await asyncio.wait_for(reader.readexactly(5), timeout)
    except asyncio.IncompleteReadError as exc:
        raise ParseError("connection closed before KEXINIT") from exc
    packet_length, padding_length = struct.unpack("!IB", header)
    if packet_length < 5 or packet_length > MAX_PACKET or padding_length >= packet_length:
        raise ParseError("invalid SSH packet length")
    try:
        rest = await asyncio.wait_for(reader.readexactly(packet_length - 1), timeout)
    except asyncio.IncompleteReadError as exc:
        raise ParseError("truncated SSH packet") from exc
    return rest[: packet_length - 1 - padding_length]


async def read_kexinit(reader: asyncio.StreamReader, timeout: float) -> KexInit:
    for _ in range(8):
        payload = await read_packet(reader, timeout)
        if not payload:
            raise ParseError("empty SSH packet")
        if payload[0] == SSH_MSG_KEXINIT:
            return parse_kexinit(payload)
        if payload[0] == SSH_MSG_DISCONNECT:
            raise ParseError("server disconnected before KEXINIT")
        if payload[0] not in (SSH_MSG_IGNORE, SSH_MSG_DEBUG):
            raise ParseError(f"unexpected SSH message {payload[0]} before KEXINIT")
    raise ParseError("no KEXINIT within the first packets")


def build_kexinit(
    kex: list[str],
    host_keys: list[str],
    ciphers: list[str],
    macs: list[str],
    cookie: bytes = b"\x00" * 16,
) -> bytes:
    """Build a KEXINIT packet. Used by tests and the lab's fake servers."""

    def name_list(names: list[str]) -> bytes:
        raw = ",".join(names).encode("ascii")
        return struct.pack("!I", len(raw)) + raw

    payload = bytes([SSH_MSG_KEXINIT]) + cookie
    for names in (kex, host_keys, ciphers, ciphers, macs, macs, ["none"], ["none"], [], []):
        payload += name_list(names)
    payload += b"\x00" + b"\x00\x00\x00\x00"
    padding = 8 - ((len(payload) + 5) % 8)
    if padding < 4:
        padding += 8
    return struct.pack("!IB", len(payload) + padding + 1, padding) + payload + b"\x00" * padding
