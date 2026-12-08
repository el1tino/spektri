"""Wire-format builders and parsers for TLS, SSH and DNS."""

from __future__ import annotations

import asyncio
import struct
from collections.abc import Awaitable, Callable
from typing import TypeVar

import pytest

from spektri.collectors.network import ssh_wire
from spektri.collectors.network.ssh import CLIENT_KEX, negotiate
from spektri.collectors.network.tls_constants import TLS12, TLS13, group_name
from spektri.collectors.network.tls_wire import (
    HRR_RANDOM,
    build_client_hello,
    legacy_kex_kind,
    parse_certificate_list,
    parse_server_hello,
    parse_server_key_exchange,
    read_server_response,
)
from spektri.core import dnstxt
from spektri.core.errors import ParseError

X25519, X25519MLKEM768 = 0x001D, 0x11EC
T = TypeVar("T")


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def server_hello_body(
    *,
    random: bytes,
    suite: int = 0x1302,
    version: int | None = TLS13,
    group: int | None = X25519MLKEM768,
) -> bytes:
    exts = b""
    if version is not None:
        exts += _ext(43, struct.pack("!H", version))
    if group is not None:
        exts += _ext(51, struct.pack("!H", group))
    return (
        struct.pack("!H", TLS12)
        + random
        + b"\x20"
        + b"\x11" * 32
        + struct.pack("!H", suite)
        + b"\x00"
        + struct.pack("!H", len(exts))
        + exts
    )


def record(handshake_type: int, body: bytes) -> bytes:
    msg = bytes([handshake_type]) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0303, len(msg)) + msg


def drive[T](data: bytes, read: Callable[[asyncio.StreamReader], Awaitable[T]]) -> T:
    """Run a stream parser over fixed bytes (the reader must be built inside a loop)."""

    async def go() -> T:
        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()
        return await read(reader)

    return asyncio.run(go())


# --- TLS ---------------------------------------------------------------------------------
def _extensions(hello: bytes) -> dict[int, bytes]:
    body = hello[9:]
    offset = 2 + 32
    offset += 1 + body[offset]
    (suites_len,) = struct.unpack("!H", body[offset : offset + 2])
    offset += 2 + suites_len
    offset += 1 + body[offset]
    (ext_len,) = struct.unpack("!H", body[offset : offset + 2])
    offset += 2
    exts: dict[int, bytes] = {}
    end = offset + ext_len
    while offset < end:
        ext_type, length = struct.unpack("!HH", body[offset : offset + 4])
        exts[ext_type] = body[offset + 4 : offset + 4 + length]
        offset += 4 + length
    return exts


def test_tls13_client_hello_has_empty_key_share_and_offered_groups() -> None:
    hello = build_client_hello(server_name="lab.example", groups=[X25519MLKEM768, X25519])
    assert hello[0] == 22 and hello[5] == 1  # handshake record, ClientHello
    assert struct.unpack("!H", hello[3:5])[0] == len(hello) - 5
    exts = _extensions(hello)
    assert exts[51] == b"\x00\x00"  # empty key_share: the server must name its group
    assert exts[43] == b"\x02\x03\x04"  # supported_versions: TLS 1.3 only
    assert exts[10] == b"\x00\x04\x11\xec\x00\x1d"
    assert b"lab.example" in exts[0]


def test_legacy_client_hello_has_no_tls13_extensions() -> None:
    hello = build_client_hello(server_name=None, groups=[X25519], max_version=TLS12)
    exts = _extensions(hello)
    assert 43 not in exts and 51 not in exts and 0 not in exts
    assert struct.unpack("!H", hello[9:11])[0] == TLS12


def test_parse_hello_retry_request_names_the_group() -> None:
    sh = parse_server_hello(server_hello_body(random=HRR_RANDOM, group=X25519MLKEM768))
    assert sh.is_hrr
    assert sh.version == TLS13
    assert sh.selected_group == X25519MLKEM768
    assert group_name(X25519MLKEM768) == "X25519MLKEM768"


def test_parse_server_hello_tls12_and_downgrade_sentinel() -> None:
    random = b"\x01" * 24 + b"DOWNGRD\x01"
    sh = parse_server_hello(
        server_hello_body(random=random, suite=0xC02F, version=None, group=None)
    )
    assert not sh.is_hrr and sh.version == TLS12 and sh.downgrade_sentinel
    assert sh.selected_group is None


def test_short_server_hello_raises_parse_error() -> None:
    with pytest.raises(ParseError):
        parse_server_hello(b"\x03\x03" + b"\x00" * 10)


def test_certificate_list_round_trip() -> None:
    certs = [b"A" * 10, b"B" * 300]
    inner = b"".join(len(c).to_bytes(3, "big") + c for c in certs)
    assert parse_certificate_list(len(inner).to_bytes(3, "big") + inner) == certs
    with pytest.raises(ParseError):
        parse_certificate_list(b"\x00\x00\x10\x00")


def test_server_key_exchange_names_ecdhe_group_and_dhe_size() -> None:
    assert legacy_kex_kind(0xC02F) == "ecdhe"  # ECDHE-RSA-AES128-GCM-SHA256
    assert legacy_kex_kind(0x009E) == "dhe"
    assert legacy_kex_kind(0x009C) == "rsa"
    assert parse_server_key_exchange(b"\x03\x00\x1d\x20" + b"\x00" * 32, 0xC02F) == "x25519"
    prime = b"\xff" * 256
    assert (
        parse_server_key_exchange(struct.pack("!H", 256) + prime + b"\x00\x01\x02", 0x009E)
        == "modp2048"
    )
    with pytest.raises(ParseError):
        parse_server_key_exchange(b"\x01\x00", 0x009E)


def test_read_server_response_hrr() -> None:
    data = record(2, server_hello_body(random=HRR_RANDOM, group=X25519))
    resp = drive(data, read_server_response)
    assert resp.kind == "hrr" and resp.server_hello is not None
    assert resp.server_hello.selected_group == X25519


def test_read_server_response_alert_and_garbage() -> None:
    alert = struct.pack("!BHH", 21, 0x0303, 2) + b"\x02\x28"
    assert drive(alert, read_server_response).alert == 40
    assert drive(b"HTTP/1.1 400 Bad\r\n\r\n", read_server_response).kind == "not_tls"
    assert drive(b"", read_server_response).kind == "closed"


def test_read_server_response_tls12_certificate_and_key_exchange() -> None:
    sh = server_hello_body(random=b"\x05" * 32, suite=0xC02F, version=None, group=None)
    cert = b"C" * 20
    certs = (len(cert) + 3).to_bytes(3, "big") + len(cert).to_bytes(3, "big") + cert
    ske = b"\x03\x00\x17\x41" + b"\x04" * 65
    data = record(2, sh) + record(11, certs) + record(12, ske) + record(14, b"")
    resp = drive(
        data, lambda r: read_server_response(r, want_certificates=True, want_key_exchange=True)
    )
    assert resp.certificates == [cert]
    assert resp.key_exchange == "secp256r1"


# --- SSH ---------------------------------------------------------------------------------
def test_parse_banner_extracts_product_and_version() -> None:
    banner = ssh_wire.parse_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
    assert banner.proto_version == "2.0"
    assert banner.product == "openssh" and banner.version == "9.6p1"
    assert banner.comments == "Ubuntu-3ubuntu13.5"
    with pytest.raises(ParseError):
        ssh_wire.parse_banner("HTTP/1.1 200 OK")


def test_kexinit_round_trip_and_negotiation() -> None:
    kex = [
        "mlkem768x25519-sha256",
        "curve25519-sha256",
        "ext-info-s",
        "kex-strict-s-v00@openssh.com",
    ]
    packet = ssh_wire.build_kexinit(
        kex, ["ssh-ed25519"], ["aes256-gcm@openssh.com"], ["hmac-sha2-256"]
    )
    parsed = drive(packet, lambda r: ssh_wire.read_kexinit(r, 1.0))
    assert parsed.kex_algorithms == tuple(kex)
    assert parsed.real_kex == ("mlkem768x25519-sha256", "curve25519-sha256")
    assert parsed.server_host_key_algorithms == ("ssh-ed25519",)
    assert negotiate(CLIENT_KEX, parsed.real_kex) == "mlkem768x25519-sha256"
    assert negotiate(CLIENT_KEX, ["curve25519-sha256"]) == "curve25519-sha256"
    assert negotiate(CLIENT_KEX, ["diffie-hellman-group1-sha1"]) is None


def test_read_banner_skips_pre_banner_lines() -> None:
    data = b"Welcome to the lab\r\nSSH-2.0-dropbear_2024.86\r\n"
    banner = drive(data, lambda r: ssh_wire.read_banner(r, 1.0))
    assert banner.product == "dropbear" and banner.version == "2024.86"


# --- DNS ---------------------------------------------------------------------------------
def _txt_answer(query: bytes, texts: list[bytes]) -> bytes:
    qid = query[:2]
    question = query[12:]
    answers = b""
    for text in texts:
        rdata = bytes([len(text)]) + text
        answers += b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(rdata)) + rdata
    header = qid + struct.pack("!HHHHH", 0x8180, 1, len(texts), 0, 0)
    return header + question + answers


def test_dns_txt_round_trip() -> None:
    query = dnstxt.build_query("_spektri-scope.example.eu", query_id=0x1234)
    texts, truncated = dnstxt.parse_txt_response(_txt_answer(query, [b"spektri-scope=abc"]), 0x1234)
    assert texts == ["spektri-scope=abc"] and not truncated
    with pytest.raises(ParseError):
        dnstxt.parse_txt_response(_txt_answer(query, [b"x"]), 0x9999)


# --- regressions -------------------------------------------------------------------------
def _cert_with_malformed_san() -> bytes:
    """A self-signed certificate whose SubjectAlternativeName holds a wrong ASN.1 tag.

    ``cryptography`` parses extensions lazily, so loading succeeds and the error only
    appears when the extension is read."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("aaaaaaaa.test")]), False)
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    good = b"\x82\x0daaaaaaaa.test"  # dNSName [2]
    assert der.count(good) == 1
    return der.replace(good, b"\x30\x0daaaaaaaa.test")


def test_malformed_certificate_extension_raises_parse_error() -> None:
    from spektri.collectors.network import x509info

    with pytest.raises(ParseError, match="certificate #0"):
        x509info.describe_chain([_cert_with_malformed_san()], "aaaaaaaa.test")


def _cert_with_negative_serial() -> bytes:
    """A certificate whose serial number is negative, as some distro trust roots are."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x5A5A5A5A)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    positive = b"\x02\x04\x5a\x5a\x5a\x5a"
    assert der.count(positive) == 1
    return der.replace(positive, b"\x02\x04\xa5\xa5\xa5\xa5")  # the same length, negative


def test_certificates_that_bend_rfc_5280_print_no_library_warnings() -> None:
    """Found by the Docker lab: a trust-store root with a negative serial made cryptography
    print a deprecation warning on the operator's terminal in the middle of a scan."""
    import warnings

    from spektri.collectors.network import x509info

    der = _cert_with_negative_serial()
    with warnings.catch_warnings():
        warnings.simplefilter("error")  # any warning fails the test
        try:
            cert = x509info.load_der(der)
            x509info.describe(cert, 0)
            x509info._index([cert], {}, {})
        except ParseError:
            pass  # a future cryptography may refuse such certificates outright; also fine


def test_windows_nameservers_are_read_from_the_registry() -> None:
    class Key:
        def __init__(self, values: dict[str, str], children: dict[str, Key] | None = None):
            self.values, self.children = values, children or {}

        def __enter__(self) -> Key:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

    tcpip = Key(
        {"NameServer": ""},
        {
            "Interfaces": Key(
                {},
                {
                    "{a}": Key({"DhcpNameServer": "192.168.1.1 192.168.1.2"}),
                    "{b}": Key({"NameServer": "10.0.0.53,192.168.1.1"}),
                },
            )
        },
    )

    class Registry:
        HKEY_LOCAL_MACHINE = Key({}, {dnstxt.WINDOWS_TCPIP_KEYS[0]: tcpip})

        @staticmethod
        def OpenKey(parent: Key, name: str) -> Key:
            if name not in parent.children:
                raise OSError(name)
            return parent.children[name]

        @staticmethod
        def EnumKey(key: Key, index: int) -> str:
            names = list(key.children)
            if index >= len(names):
                raise OSError(index)
            return names[index]

        @staticmethod
        def QueryValueEx(key: Key, name: str) -> tuple[str, int]:
            if name not in key.values:
                raise OSError(name)
            return key.values[name], 1

    assert dnstxt.windows_nameservers(Registry) == ["192.168.1.1", "192.168.1.2", "10.0.0.53"]


def test_dns_server_override_and_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(dnstxt.DNS_SERVER_ENV, "10.9.9.9, 10.0.0.53")
    assert dnstxt.system_nameservers() == ["10.9.9.9", "10.0.0.53"]
    tried: list[str] = []

    def at(name: str, server: str, timeout: float) -> list[str]:
        tried.append(server)
        if server == "10.9.9.9":
            raise TimeoutError("stale DHCP server")
        return ["spektri-scope=abc"]

    monkeypatch.setattr(dnstxt, "_lookup_txt_at", at)
    assert dnstxt.lookup_txt("_spektri-scope.example.eu") == ["spektri-scope=abc"]
    assert tried == ["10.9.9.9", "10.0.0.53"]
