"""Describe X.509 certificates for the inventory (spec 4.4).

Only public certificates are parsed. Per certificate Spektri records the key algorithm,
size or curve, signature algorithm, validity, whether it is a CA, the fingerprint and
the subject/issuer with personal data redacted. When the server does not send its
root, the root is looked up in the local trust store so that a P-256 root is seen too.
"""

from __future__ import annotations

import os
import ssl
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.utils import CryptographyDeprecationWarning

from spektri.core.errors import ParseError
from spektri.core.redact import redact_name

try:  # ML-DSA keys are recognised when the installed cryptography supports them.
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa

    _MLDSA_TYPES: dict[type[Any], str] = {
        _mldsa.MLDSA44PublicKey: "ml-dsa-44",
        _mldsa.MLDSA65PublicKey: "ml-dsa-65",
        _mldsa.MLDSA87PublicKey: "ml-dsa-87",
    }
except ImportError:  # pragma: no cover - depends on the cryptography version
    _MLDSA_TYPES = {}

MAX_CA_BUNDLE = 5 * 1024 * 1024
CURVE_NAMES = {"secp256r1": "secp256r1", "prime256v1": "secp256r1"}


@dataclass(frozen=True)
class CertInfo:
    position: int
    source: str  # "server" or "trust-store"
    key_algorithm: str  # rsa, dsa, secp256r1, ed25519, ml-dsa-65, or an OID
    key_bits: int | None
    curve: str | None
    signature_algorithm: str
    signature_hash: str | None
    is_ca: bool
    self_signed: bool
    not_before: datetime
    not_after: datetime
    fingerprint_sha256: str
    subject: str
    issuer: str
    san_count: int
    covers_host: bool | None

    def days_to_expiry(self, now: datetime | None = None) -> int:
        now = now or datetime.now(UTC)
        return (self.not_after - now).days

    def params(self, now: datetime | None = None) -> dict[str, Any]:
        return {
            "position": self.position,
            "source": self.source,
            "key_bits": self.key_bits,
            "curve": self.curve,
            "signature_algorithm": self.signature_algorithm,
            "signature_hash": self.signature_hash,
            "is_ca": self.is_ca,
            "is_root": self.self_signed,
            "not_before": self.not_before.date().isoformat(),
            "not_after": self.not_after.date().isoformat(),
            "days_to_expiry": self.days_to_expiry(now),
            "fingerprint_sha256": self.fingerprint_sha256,
            "subject": self.subject,
            "issuer": self.issuer,
            "san_count": self.san_count,
            "covers_host": self.covers_host,
        }


def _key_description(cert: x509.Certificate) -> tuple[str, int | None, str | None]:
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return cert.public_key_algorithm_oid.dotted_string, None, None
    if isinstance(key, rsa.RSAPublicKey):
        return "rsa", key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        curve = CURVE_NAMES.get(key.curve.name, key.curve.name)
        return curve, key.curve.key_size, curve
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "ed25519", 256, None
    if isinstance(key, ed448.Ed448PublicKey):
        return "ed448", 456, None
    if isinstance(key, dsa.DSAPublicKey):
        return "dsa", key.key_size, None
    for key_type, name in _MLDSA_TYPES.items():
        if isinstance(key, key_type):
            return name, None, None
    return cert.public_key_algorithm_oid.dotted_string, None, None


def _is_ca(cert: x509.Certificate, self_signed: bool) -> bool:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return self_signed  # v1 roots have no extensions
    return bool(bc.ca)


def _san(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    names: list[str] = [n.lower() for n in ext.get_values_for_type(x509.DNSName)]
    names += [str(ip) for ip in ext.get_values_for_type(x509.IPAddress)]
    return names


def _covers(host: str | None, names: list[str]) -> bool | None:
    if not host:
        return None
    host = host.lower()
    for name in names:
        if name == host:
            return True
        if name.startswith("*.") and host.count(".") == name.count(".") and host.endswith(name[1:]):
            return True
    return False


@contextmanager
def lenient() -> Iterator[None]:
    """Silence cryptography's warnings about certificates that bend RFC 5280.

    Real certificates do (distro trust stores ship roots with negative serial numbers), and
    ``cryptography`` warns on stderr when it meets one, often lazily on first access. Spektri
    observes such certificates; it must not spray library warnings at the operator.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        yield


def load_der(der: bytes) -> x509.Certificate:
    try:
        with lenient():
            return x509.load_der_x509_certificate(der)
    except ValueError as exc:
        raise ParseError(f"cannot parse certificate: {exc}") from exc


def describe(
    cert: x509.Certificate, position: int, source: str = "server", host: str | None = None
) -> CertInfo:
    """Describe one certificate. Fields the server controls are parsed lazily by
    ``cryptography``, which raises ``ValueError`` for malformed ones (for example a broken
    SubjectAlternativeName); those become :class:`ParseError` like any bad server data."""
    try:
        with lenient():
            return _describe(cert, position, source, host)
    except ValueError as exc:
        raise ParseError(f"cannot parse certificate #{position}: {exc}") from exc


def _describe(cert: x509.Certificate, position: int, source: str, host: str | None) -> CertInfo:
    key_algorithm, bits, curve = _key_description(cert)
    self_signed = cert.subject == cert.issuer
    try:
        sig_hash = cert.signature_hash_algorithm
        hash_name = sig_hash.name if sig_hash is not None else None
    except UnsupportedAlgorithm:
        hash_name = None
    sig_oid = cert.signature_algorithm_oid
    names = _san(cert)
    return CertInfo(
        position=position,
        source=source,
        key_algorithm=key_algorithm,
        key_bits=bits,
        curve=curve,
        signature_algorithm=getattr(sig_oid, "_name", None) or sig_oid.dotted_string,
        signature_hash=hash_name,
        is_ca=_is_ca(cert, self_signed),
        self_signed=self_signed,
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex(),
        subject=redact_name(cert.subject),
        issuer=redact_name(cert.issuer),
        san_count=len(names),
        covers_host=_covers(host, names) if position == 0 else None,
    )


# --- trust store lookup --------------------------------------------------------------------
# The trust store only adds the root a server did not send. It is optional: a bundle that
# cannot be read (SSL_CERT_FILE pointing at another user's file, a locked-down system
# bundle) is skipped, never allowed to fail the endpoint.
def _is_file(item: str) -> bool:
    try:
        return Path(item).is_file()
    except OSError:  # Path.is_file() raises PermissionError instead of returning False
        return False


def _bundle_paths() -> list[Path]:
    paths = ssl.get_default_verify_paths()
    candidates = [
        os.environ.get("SSL_CERT_FILE"),
        paths.cafile,
        paths.openssl_cafile,
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ]
    try:
        import certifi  # noqa: PLC0415 - optional

        candidates.append(certifi.where())
    except ImportError:
        pass
    seen: list[Path] = []
    for item in candidates:
        if item and _is_file(item) and Path(item) not in seen:
            seen.append(Path(item))
    return seen


@lru_cache(maxsize=1)
def trust_store() -> tuple[dict[bytes, x509.Certificate], dict[bytes, x509.Certificate]]:
    """Index system trust anchors by subject (DER) and by subject key identifier."""
    by_subject: dict[bytes, x509.Certificate] = {}
    by_ski: dict[bytes, x509.Certificate] = {}
    for path in _bundle_paths():
        try:
            if path.stat().st_size > MAX_CA_BUNDLE:
                continue
            with lenient():
                certs = x509.load_pem_x509_certificates(path.read_bytes())
        except (OSError, ValueError):
            continue
        _index(certs, by_subject, by_ski)
    _index(_windows_store_certificates(), by_subject, by_ski)
    return by_subject, by_ski


def _windows_store_certificates() -> list[x509.Certificate]:
    """Roots and intermediates from the Windows certificate store (no PEM bundle there)."""
    enum = getattr(ssl, "enum_certificates", None)  # Windows only
    if enum is None:
        return []
    certs: list[x509.Certificate] = []
    for store in ("ROOT", "CA"):
        try:
            entries = enum(store)
        except OSError:
            continue
        for der, encoding, _trust in entries:
            if encoding != "x509_asn":
                continue
            try:
                with lenient():
                    certs.append(x509.load_der_x509_certificate(der))
            except ValueError:
                continue
    return certs


def _index(
    certs: list[x509.Certificate],
    by_subject: dict[bytes, x509.Certificate],
    by_ski: dict[bytes, x509.Certificate],
) -> None:
    for cert in certs:
        try:
            with lenient():
                by_subject.setdefault(cert.subject.public_bytes(), cert)
                ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
                by_ski.setdefault(ski.value.digest, cert)
        except x509.ExtensionNotFound:
            pass
        except ValueError:
            continue  # a malformed store entry must not break chain analysis


def find_issuer_in_trust_store(cert: x509.Certificate) -> x509.Certificate | None:
    by_subject, by_ski = trust_store()
    try:
        aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        if aki.key_identifier and aki.key_identifier in by_ski:
            return by_ski[aki.key_identifier]
    except x509.ExtensionNotFound:
        pass
    return by_subject.get(cert.issuer.public_bytes())


def describe_chain(
    ders: list[bytes], host: str | None, use_trust_store: bool = True
) -> list[CertInfo]:
    """Describe the server's chain, adding the trust-store root when it was not sent."""
    certs = [load_der(d) for d in ders]
    infos = [describe(c, i, "server", host) for i, c in enumerate(certs)]
    if use_trust_store and certs and certs[-1].subject != certs[-1].issuer:
        try:
            root = find_issuer_in_trust_store(certs[-1])
        except ValueError as exc:
            raise ParseError(f"cannot parse certificate #{len(certs) - 1}: {exc}") from exc
        except OSError:
            root = None  # the trust store is optional; the server's own chain is what counts
        if root is not None:
            infos.append(describe(root, len(certs), "trust-store", host))
    return infos
