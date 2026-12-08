"""Loopback-only test servers and a throwaway PKI.

Nothing here listens on anything but 127.0.0.0/8, and every server answers only the
handshake bytes Spektri needs.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import socket
import ssl
import sys
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from spektri.collectors.network.ssh_wire import build_kexinit

KeyKind = str  # "p256" | "p384" | "rsa2048" | "rsa1024"

# Test servers are built with the stdlib ssl module: they offer ML-KEM hybrids only when
# Python links OpenSSL 3.5 or later (CI runs a job in a Debian trixie container for that).
SERVER_HAS_MLKEM = ssl.OPENSSL_VERSION_INFO >= (3, 5)
requires_mlkem = pytest.mark.skipif(not SERVER_HAS_MLKEM, reason="test server needs OpenSSL >= 3.5")
# Python 3.13 added SSLSocket.get_unverified_chain(); 3.12 only sees the leaf.
requires_full_chain = pytest.mark.skipif(sys.version_info < (3, 13), reason="needs Python 3.13+")


def _key(kind: KeyKind) -> ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey:
    if kind == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    if kind.startswith("rsa"):
        return rsa.generate_private_key(65537, int(kind[3:]))
    raise ValueError(kind)


@dataclass
class PKI:
    chain_pem: Path  # leaf followed by the CA
    key_pem: Path
    ca_pem: Path


def make_pki(
    directory: Path,
    *,
    ca: KeyKind = "p256",
    leaf: KeyKind = "p256",
    names: tuple[str, ...] = ("localhost", "127.0.0.1"),
    leaf_hash: hashes.HashAlgorithm | None = None,
) -> PKI:
    """A test CA and a leaf certificate. Keys are written only inside ``directory``."""
    directory.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.UTC)
    ca_key = _key(ca)
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, f"Spektri Test CA {ca}"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Spektri Lab"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = _key(leaf)
    sans: list[x509.GeneralName] = []
    for name in names:
        try:
            import ipaddress

            sans.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            sans.append(x509.DNSName(name))
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, leaf_hash or hashes.SHA256())
    )
    chain = directory / "chain.pem"
    chain.write_bytes(
        leaf_cert.public_bytes(serialization.Encoding.PEM)
        + ca_cert.public_bytes(serialization.Encoding.PEM)
    )
    key = directory / "key.pem"
    key.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ca_path = directory / "ca.pem"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    return PKI(chain, key, ca_path)


@dataclass
class _Server:
    host: str = "127.0.0.1"
    port: int = 0
    _sock: socket.socket | None = None
    _thread: threading.Thread | None = None
    _stop: threading.Event = field(default_factory=threading.Event)
    connections: int = 0

    def start(self) -> _Server:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(64)
        sock.settimeout(0.2)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def _loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, OSError):
                continue
            self.connections += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        if self._sock:
            self._sock.close()

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"


def tls_context(
    pki: PKI,
    *,
    curve: str | None = None,
    max_version: ssl.TLSVersion | None = None,
    min_version: ssl.TLSVersion | None = None,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki.chain_pem, pki.key_pem)
    if curve:
        ctx.set_ecdh_curve(curve)  # one classical group only: a server without hybrid groups
    if min_version:
        ctx.minimum_version = min_version
    if max_version:
        ctx.maximum_version = max_version
    return ctx


@dataclass
class TLSServer(_Server):
    context: ssl.SSLContext | None = None

    def _serve(self, conn: socket.socket) -> None:
        assert self.context is not None
        conn.settimeout(5)
        with contextlib.suppress(OSError, ssl.SSLError):
            with self.context.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(1)
                with contextlib.suppress(OSError):
                    tls.recv(1)
            return
        conn.close()


OPENSSH_96 = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
OPENSSH_10 = "SSH-2.0-OpenSSH_10.0"
CLASSIC_KEX = [
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "diffie-hellman-group14-sha256",
    "ext-info-s",
    "kex-strict-s-v00@openssh.com",
]
PQ_KEX = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    *CLASSIC_KEX,
]


@dataclass
class SSHServer(_Server):
    banner: str = OPENSSH_10
    kex: list[str] = field(default_factory=lambda: list(PQ_KEX))
    host_keys: list[str] = field(
        default_factory=lambda: ["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"]
    )
    ciphers: list[str] = field(
        default_factory=lambda: [
            "chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com",
            "aes128-ctr",
        ]
    )
    macs: list[str] = field(
        default_factory=lambda: ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"]
    )

    def _serve(self, conn: socket.socket) -> None:
        conn.settimeout(5)
        with contextlib.suppress(OSError), conn:
            conn.sendall(self.banner.encode() + b"\r\n")
            conn.recv(256)  # client banner
            conn.sendall(build_kexinit(self.kex, self.host_keys, self.ciphers, self.macs))
            with contextlib.suppress(OSError):
                conn.recv(4096)


@dataclass
class SMTPServer(_Server):
    context: ssl.SSLContext | None = None
    offer_starttls: bool = True

    def _serve(self, conn: socket.socket) -> None:
        assert self.context is not None
        conn.settimeout(5)
        with contextlib.suppress(OSError, ssl.SSLError):
            f = conn.makefile("rb")
            conn.sendall(b"220 mail.lab.invalid ESMTP\r\n")
            f.readline()  # EHLO
            caps = b"250-mail.lab.invalid\r\n250-PIPELINING\r\n"
            caps += b"250 STARTTLS\r\n" if self.offer_starttls else b"250 8BITMIME\r\n"
            conn.sendall(caps)
            line = f.readline()
            if not line.upper().startswith(b"STARTTLS"):
                conn.sendall(b"221 bye\r\n")
                conn.close()
                return
            conn.sendall(b"220 2.0.0 Ready to start TLS\r\n")
            with self.context.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(1)
                with contextlib.suppress(OSError):
                    tls.recv(1)
            return
        conn.close()


@contextlib.contextmanager
def running(*servers: _Server) -> Iterator[None]:
    for server in servers:
        server.start()
    try:
        yield
    finally:
        for server in servers:
            server.stop()


def write_scope(
    path: Path,
    endpoints: list[str] | None = None,
    *,
    hosts: list[str] | None = None,
    cidrs: list[str] | None = None,
    ports: list[int] | None = None,
    valid_from: dt.date | None = None,
    days: int = 30,
) -> Path:
    from spektri.core.scope import default_scope, dump_scope

    scope = default_scope(
        "test-lab",
        "Test Approver",
        "LAB-1",
        hosts=hosts or [],
        cidrs=cidrs or [],
        ports=ports or [443],
        endpoints=endpoints or [],
        validity_days=days,
        today=valid_from,
    )
    path.write_text(dump_scope(scope), encoding="utf-8")
    return path
