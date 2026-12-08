"""STARTTLS preambles for SMTP, IMAP, POP3 and LDAP (spec 4.4).

Each preamble upgrades a plaintext connection to the point where the next bytes the
client sends are a TLS ClientHello. No credentials are sent and no commands beyond
the greeting, capability check and STARTTLS are used.
"""

from __future__ import annotations

import asyncio

from spektri.core.errors import ParseError

CLIENT_NAME = b"spektri.invalid"
MAX_LINE = 4096
MAX_LINES = 64

# LDAPMessage { messageID 1, extendedReq { requestName "1.3.6.1.4.1.1466.20037" } }
LDAP_STARTTLS_OID = b"1.3.6.1.4.1.1466.20037"
LDAP_STARTTLS_REQUEST = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x16" + LDAP_STARTTLS_OID


class StartTLSRefused(Exception):
    """The server does not offer STARTTLS."""


async def _line(reader: asyncio.StreamReader) -> bytes:
    try:
        line = await reader.readuntil(b"\n")
    except asyncio.LimitOverrunError as exc:
        raise ParseError("line too long") from exc
    except asyncio.IncompleteReadError as exc:
        raise ParseError("connection closed during STARTTLS negotiation") from exc
    if len(line) > MAX_LINE:
        raise ParseError("line too long")
    return line.rstrip(b"\r\n")


async def _smtp_reply(reader: asyncio.StreamReader) -> tuple[int, list[bytes]]:
    lines: list[bytes] = []
    for _ in range(MAX_LINES):
        line = await _line(reader)
        if len(line) < 3 or not line[:3].isdigit():
            raise ParseError(f"bad SMTP reply {line[:40]!r}")
        lines.append(line[4:])
        if len(line) == 3 or line[3:4] == b" ":
            return int(line[:3]), lines
    raise ParseError("SMTP reply has too many lines")


async def smtp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> None:
    code, _ = await asyncio.wait_for(_smtp_reply(reader), timeout)
    if code != 220:
        raise StartTLSRefused(f"SMTP greeting {code}")
    writer.write(b"EHLO " + CLIENT_NAME + b"\r\n")
    await writer.drain()
    code, lines = await asyncio.wait_for(_smtp_reply(reader), timeout)
    if code != 250 or not any(item.upper().startswith(b"STARTTLS") for item in lines):
        raise StartTLSRefused("SMTP server does not offer STARTTLS")
    writer.write(b"STARTTLS\r\n")
    await writer.drain()
    code, _ = await asyncio.wait_for(_smtp_reply(reader), timeout)
    if code != 220:
        raise StartTLSRefused(f"SMTP STARTTLS answered {code}")


async def imap(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> None:
    greeting = await asyncio.wait_for(_line(reader), timeout)
    if not greeting.upper().startswith(b"* OK"):
        raise StartTLSRefused("IMAP greeting is not OK")
    writer.write(b"s1 STARTTLS\r\n")
    await writer.drain()
    for _ in range(MAX_LINES):
        line = await asyncio.wait_for(_line(reader), timeout)
        if line.startswith(b"s1 "):
            if line[3:5].upper() != b"OK":
                raise StartTLSRefused("IMAP STARTTLS refused")
            return
    raise ParseError("no tagged IMAP response")


async def pop3(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> None:
    greeting = await asyncio.wait_for(_line(reader), timeout)
    if not greeting.startswith(b"+OK"):
        raise StartTLSRefused("POP3 greeting is not +OK")
    writer.write(b"STLS\r\n")
    await writer.drain()
    reply = await asyncio.wait_for(_line(reader), timeout)
    if not reply.startswith(b"+OK"):
        raise StartTLSRefused("POP3 STLS refused")


def _ber_length(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise ParseError("truncated BER length")
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    count = first & 0x7F
    if count == 0 or count > 4 or pos + 1 + count > len(data):
        raise ParseError("bad BER length")
    return int.from_bytes(data[pos + 1 : pos + 1 + count], "big"), pos + 1 + count


def parse_ldap_extended_response(data: bytes) -> int:
    """Return the resultCode of an LDAP ExtendedResponse."""
    if not data or data[0] != 0x30:
        raise ParseError("LDAP response is not a SEQUENCE")
    _, pos = _ber_length(data, 1)
    if pos >= len(data) or data[pos] != 0x02:
        raise ParseError("LDAP response lacks messageID")
    length, pos = _ber_length(data, pos + 1)
    pos += length
    if pos >= len(data) or data[pos] != 0x78:  # [APPLICATION 24] ExtendedResponse
        raise ParseError("not an LDAP ExtendedResponse")
    _, pos = _ber_length(data, pos + 1)
    if pos + 2 >= len(data) or data[pos] != 0x0A:  # ENUMERATED resultCode
        raise ParseError("LDAP ExtendedResponse lacks resultCode")
    length, pos = _ber_length(data, pos + 1)
    if length < 1 or pos + length > len(data):
        raise ParseError("bad LDAP resultCode")
    return int.from_bytes(data[pos : pos + length], "big")


async def ldap(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> None:
    writer.write(LDAP_STARTTLS_REQUEST)
    await writer.drain()
    header = await asyncio.wait_for(reader.readexactly(2), timeout)
    if header[0] != 0x30:
        raise ParseError("LDAP response is not a SEQUENCE")
    if header[1] < 0x80:
        rest = await asyncio.wait_for(reader.readexactly(header[1]), timeout)
        data = header + rest
    else:
        count = header[1] & 0x7F
        if count == 0 or count > 2:
            raise ParseError("LDAP response too large")
        len_bytes = await asyncio.wait_for(reader.readexactly(count), timeout)
        body_len = int.from_bytes(len_bytes, "big")
        if body_len > 4096:
            raise ParseError("LDAP response too large")
        data = header + len_bytes + await asyncio.wait_for(reader.readexactly(body_len), timeout)
    if parse_ldap_extended_response(data) != 0:
        raise StartTLSRefused("LDAP StartTLS refused")


PREAMBLES = {"smtp": smtp, "imap": imap, "pop3": pop3, "ldap": ldap}
