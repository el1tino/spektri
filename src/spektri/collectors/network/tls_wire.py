"""A minimal TLS ClientHello builder and ServerHello parser (spec 4.4).

The probe sends a TLS 1.3 ClientHello whose ``supported_groups`` lists the groups to
test and whose ``key_share`` is empty. A TLS 1.3 server must then answer with a
HelloRetryRequest naming the group it wants. Spektri reads that one message and
closes the connection: it needs no ML-KEM code, sends no key material and never
completes a handshake.

Every function that reads server bytes raises only :class:`ParseError`.
"""

from __future__ import annotations

import asyncio
import os
import struct
from collections.abc import Sequence
from dataclasses import dataclass, field

from spektri.collectors.network.tls_constants import (
    LEGACY_CURVES,
    LEGACY_SUITES,
    SIG_SCHEMES_LEGACY,
    SIG_SCHEMES_TLS13,
    TLS12,
    TLS13,
    TLS13_SUITES,
    TLS_EMPTY_RENEGOTIATION_INFO_SCSV,
    group_name,
    suite_name,
)
from spektri.core.errors import ParseError

# SHA-256("HelloRetryRequest"), RFC 8446 section 4.1.3.
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

CT_CHANGE_CIPHER_SPEC, CT_ALERT, CT_HANDSHAKE = 20, 21, 22
HS_SERVER_HELLO, HS_CERTIFICATE, HS_SERVER_KEY_EXCHANGE, HS_SERVER_HELLO_DONE = 2, 11, 12, 14

EXT_SERVER_NAME = 0
EXT_SUPPORTED_GROUPS = 10
EXT_EC_POINT_FORMATS = 11
EXT_SIGNATURE_ALGORITHMS = 13
EXT_SUPPORTED_VERSIONS = 43
EXT_PSK_KEY_EXCHANGE_MODES = 45
EXT_KEY_SHARE = 51
EXT_RENEGOTIATION_INFO = 0xFF01

MAX_RECORD = 2**14 + 2048
MAX_HANDSHAKE_BYTES = 256 * 1024


# --- building ----------------------------------------------------------------------------
def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _u16_list(values: Sequence[int]) -> bytes:
    return b"".join(struct.pack("!H", v) for v in values)


def _sni(host: str) -> bytes:
    name = host.encode("idna")
    entry = b"\x00" + struct.pack("!H", len(name)) + name
    return struct.pack("!H", len(entry)) + entry


def build_client_hello(
    *,
    server_name: str | None,
    groups: Sequence[int],
    max_version: int = TLS13,
    cipher_suites: Sequence[int] | None = None,
    random: bytes | None = None,
    session_id: bytes | None = None,
) -> bytes:
    """Build one TLS record holding a ClientHello.

    ``max_version=TLS13`` produces a TLS 1.3-only hello with an empty key_share.
    Lower values produce a classic hello whose legacy_version is ``max_version``.
    """
    rnd = random if random is not None else os.urandom(32)
    if len(rnd) != 32:
        raise ValueError("random must be 32 bytes")
    tls13 = max_version >= TLS13
    sid = session_id if session_id is not None else (os.urandom(32) if tls13 else b"")
    suites = (
        list(cipher_suites)
        if cipher_suites is not None
        else (list(TLS13_SUITES) if tls13 else [*LEGACY_SUITES, TLS_EMPTY_RENEGOTIATION_INFO_SCSV])
    )

    exts = b""
    if server_name:
        exts += _ext(EXT_SERVER_NAME, _sni(server_name))
    group_list = _u16_list(groups)
    exts += _ext(EXT_SUPPORTED_GROUPS, struct.pack("!H", len(group_list)) + group_list)
    sigs = _u16_list(SIG_SCHEMES_TLS13 if tls13 else SIG_SCHEMES_LEGACY)
    if tls13:
        exts += _ext(EXT_SIGNATURE_ALGORITHMS, struct.pack("!H", len(sigs)) + sigs)
        exts += _ext(EXT_SUPPORTED_VERSIONS, b"\x02" + struct.pack("!H", TLS13))
        exts += _ext(EXT_PSK_KEY_EXCHANGE_MODES, b"\x01\x01")  # psk_dhe_ke
        exts += _ext(EXT_KEY_SHARE, b"\x00\x00")  # empty client_shares: ask for a group
    else:
        exts += _ext(EXT_EC_POINT_FORMATS, b"\x01\x00")
        if max_version >= TLS12:
            exts += _ext(EXT_SIGNATURE_ALGORITHMS, struct.pack("!H", len(sigs)) + sigs)
        exts += _ext(EXT_RENEGOTIATION_INFO, b"\x00")

    suite_bytes = _u16_list(suites)
    body = (
        struct.pack("!H", TLS12 if tls13 else max_version)
        + rnd
        + bytes([len(sid)])
        + sid
        + struct.pack("!H", len(suite_bytes))
        + suite_bytes
        + b"\x01\x00"  # compression: null only
        + struct.pack("!H", len(exts))
        + exts
    )
    handshake = bytes([1]) + len(body).to_bytes(3, "big") + body
    record_version = 0x0301 if max_version >= 0x0301 else max_version
    return struct.pack("!BHH", CT_HANDSHAKE, record_version, len(handshake)) + handshake


def legacy_client_hello(server_name: str | None, max_version: int) -> bytes:
    return build_client_hello(
        server_name=server_name, groups=LEGACY_CURVES, max_version=max_version
    )


# --- parsing ------------------------------------------------------------------------------
@dataclass
class ServerHello:
    legacy_version: int
    random: bytes
    cipher_suite: int
    extensions: dict[int, bytes] = field(default_factory=dict)

    @property
    def is_hrr(self) -> bool:
        return self.random == HRR_RANDOM

    @property
    def version(self) -> int:
        body = self.extensions.get(EXT_SUPPORTED_VERSIONS)
        if body is not None:
            if len(body) != 2:
                raise ParseError("bad supported_versions in ServerHello")
            return int(struct.unpack("!H", body)[0])
        return self.legacy_version

    @property
    def selected_group(self) -> int | None:
        body = self.extensions.get(EXT_KEY_SHARE)
        if body is None or len(body) < 2:
            return None
        # HRR: just the NamedGroup. ServerHello: NamedGroup + key_exchange.
        return int(struct.unpack("!H", body[:2])[0])

    @property
    def downgrade_sentinel(self) -> bool:
        return self.random[-8:] in (b"DOWNGRD\x01", b"DOWNGRD\x00")


@dataclass
class ProbeResponse:
    kind: str  # hrr, server_hello, alert, not_tls, closed
    server_hello: ServerHello | None = None
    alert: int | None = None
    certificates: list[bytes] = field(default_factory=list)
    detail: str = ""
    key_exchange: str | None = None  # TLS <= 1.2: group or DH size from ServerKeyExchange


def parse_server_hello(body: bytes) -> ServerHello:
    """Parse a ServerHello handshake body (without the 4-byte handshake header)."""
    if len(body) < 38:
        raise ParseError("ServerHello too short")
    legacy_version = struct.unpack("!H", body[:2])[0]
    random = body[2:34]
    sid_len = body[34]
    pos = 35 + sid_len
    if sid_len > 32 or pos + 3 > len(body):
        raise ParseError("bad ServerHello session id")
    cipher_suite = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 3  # cipher suite + compression method
    extensions: dict[int, bytes] = {}
    if pos < len(body):
        if pos + 2 > len(body):
            raise ParseError("truncated ServerHello extensions length")
        ext_total = struct.unpack("!H", body[pos : pos + 2])[0]
        pos += 2
        end = pos + ext_total
        if end > len(body):
            raise ParseError("ServerHello extensions overrun")
        while pos < end:
            if pos + 4 > end:
                raise ParseError("truncated ServerHello extension header")
            ext_type, ext_len = struct.unpack("!HH", body[pos : pos + 4])
            pos += 4
            if pos + ext_len > end:
                raise ParseError("ServerHello extension overruns")
            if ext_type in extensions:
                raise ParseError(f"duplicate ServerHello extension {ext_type}")
            extensions[ext_type] = body[pos : pos + ext_len]
            pos += ext_len
    return ServerHello(legacy_version, random, cipher_suite, extensions)


def parse_certificate_list(body: bytes) -> list[bytes]:
    """Parse a TLS 1.0-1.2 Certificate handshake body into DER certificates."""
    if len(body) < 3:
        raise ParseError("Certificate message too short")
    total = int.from_bytes(body[:3], "big")
    if 3 + total > len(body):
        raise ParseError("Certificate list overruns message")
    pos, end, certs = 3, 3 + total, []
    while pos < end:
        if pos + 3 > end:
            raise ParseError("truncated certificate length")
        length = int.from_bytes(body[pos : pos + 3], "big")
        pos += 3
        if pos + length > end:
            raise ParseError("certificate overruns list")
        certs.append(body[pos : pos + length])
        pos += length
    return certs


async def _read_exact(reader: asyncio.StreamReader, n: int) -> bytes:
    try:
        return await reader.readexactly(n)
    except asyncio.IncompleteReadError as exc:
        raise EOFError from exc


def legacy_kex_kind(cipher_suite: int) -> str:
    """``ecdhe``, ``dhe``, ``rsa`` or ``other`` for a TLS <= 1.2 cipher suite."""
    name = suite_name(cipher_suite).upper()
    for prefix, kind in (("TLS_ECDHE_", "ecdhe"), ("TLS_DHE_", "dhe"), ("TLS_RSA_", "rsa")):
        if name.startswith(prefix):
            return kind
    return "other"


def parse_server_key_exchange(body: bytes, cipher_suite: int) -> str | None:
    """Name the key exchange group in a TLS <= 1.2 ServerKeyExchange.

    ECDHE: ``ECParameters`` starts with curve_type 3 (named_curve) and a group code point.
    DHE: ``ServerDHParams`` starts with the prime p; its size names the group (``modpN``).
    """
    kind = legacy_kex_kind(cipher_suite)
    if kind == "ecdhe":
        if len(body) < 3:
            raise ParseError("ServerKeyExchange too short")
        if body[0] != 3:
            return "explicit-curve"
        return group_name(struct.unpack("!H", body[1:3])[0])
    if kind == "dhe":
        if len(body) < 2:
            raise ParseError("ServerKeyExchange too short")
        p_len = struct.unpack("!H", body[:2])[0]
        if p_len == 0 or len(body) < 2 + p_len:
            raise ParseError("ServerKeyExchange prime truncated")
        prime = body[2 : 2 + p_len].lstrip(b"\x00")
        return f"modp{len(prime) * 8}"
    return None


async def read_server_response(
    reader: asyncio.StreamReader,
    *,
    want_certificates: bool = False,
    want_key_exchange: bool = False,
) -> ProbeResponse:
    """Read records until the ServerHello and, if asked, the TLS <= 1.2 Certificate and
    ServerKeyExchange (both are plaintext before TLS 1.3)."""
    buffer = b""
    hello: ServerHello | None = None
    certificates: list[bytes] = []
    total = 0
    while True:
        try:
            header = await _read_exact(reader, 5)
        except EOFError:
            if hello is not None:
                return ProbeResponse(
                    "hrr" if hello.is_hrr else "server_hello", hello, certificates=certificates
                )
            return ProbeResponse("closed", detail="connection closed without a ServerHello")
        content_type, record_version, length = struct.unpack("!BHH", header)
        if content_type not in (CT_ALERT, CT_HANDSHAKE, CT_CHANGE_CIPHER_SPEC) or (
            record_version >> 8 != 3
        ):
            return ProbeResponse("not_tls", detail=f"unexpected bytes {header[:5].hex()}")
        if length > MAX_RECORD:
            raise ParseError("TLS record too large")
        try:
            payload = await _read_exact(reader, length)
        except EOFError:
            raise ParseError("TLS record truncated") from None
        total += length
        if total > MAX_HANDSHAKE_BYTES:
            raise ParseError("server sent too much handshake data")
        if content_type == CT_ALERT:
            if len(payload) < 2:
                raise ParseError("short alert")
            if hello is not None:
                return ProbeResponse(
                    "server_hello", hello, alert=payload[1], certificates=certificates
                )
            return ProbeResponse("alert", alert=payload[1])
        if content_type == CT_CHANGE_CIPHER_SPEC:
            continue
        buffer += payload
        while len(buffer) >= 4:
            msg_type = buffer[0]
            msg_len = int.from_bytes(buffer[1:4], "big")
            if msg_len > MAX_HANDSHAKE_BYTES:
                raise ParseError("handshake message too large")
            if len(buffer) < 4 + msg_len:
                break
            body, buffer = buffer[4 : 4 + msg_len], buffer[4 + msg_len :]
            if hello is None:
                if msg_type != HS_SERVER_HELLO:
                    raise ParseError(f"expected ServerHello, got handshake type {msg_type}")
                hello = parse_server_hello(body)
                more = want_certificates or want_key_exchange
                if hello.is_hrr or hello.version >= TLS13 or not more:
                    kind = "hrr" if hello.is_hrr else "server_hello"
                    return ProbeResponse(kind, hello)
            elif msg_type == HS_CERTIFICATE:
                certificates = parse_certificate_list(body)
                if not want_key_exchange or legacy_kex_kind(hello.cipher_suite) == "rsa":
                    return ProbeResponse("server_hello", hello, certificates=certificates)
            elif msg_type == HS_SERVER_KEY_EXCHANGE:
                return ProbeResponse(
                    "server_hello",
                    hello,
                    certificates=certificates,
                    key_exchange=parse_server_key_exchange(body, hello.cipher_suite),
                )
            elif msg_type == HS_SERVER_HELLO_DONE:
                return ProbeResponse("server_hello", hello, certificates=certificates)
