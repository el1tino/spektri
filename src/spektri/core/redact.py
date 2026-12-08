"""Redaction (spec 7, GDPR).

``standard`` (default) strips personal names and e-mail addresses from certificate
subjects, hides SAN values and makes paths relative. ``share`` additionally replaces
hosts, IPs and paths with HMAC pseudonyms, for sending results to consultants. The
pseudonym key stays on this machine, so the same host always maps to the same
pseudonym in your reports but cannot be reversed by the recipient.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import ipaddress
import os
import re
from enum import StrEnum
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID

_HOSTNAME = re.compile(r"^(\*\.)?([a-z0-9-]{1,63}\.)*[a-z0-9-]{1,63}$", re.IGNORECASE)

# Attributes that describe an organisation or a service, never a person.
_KEEP = {
    NameOID.ORGANIZATION_NAME: "O",
    NameOID.ORGANIZATIONAL_UNIT_NAME: "OU",
    NameOID.COUNTRY_NAME: "C",
    NameOID.STATE_OR_PROVINCE_NAME: "ST",
    NameOID.LOCALITY_NAME: "L",
}


class RedactionMode(StrEnum):
    STANDARD = "standard"
    SHARE = "share"


def looks_like_hostname(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return bool(_HOSTNAME.match(value)) and "." in value
    return True


def redact_name(name: x509.Name) -> str:
    """Render a certificate subject or issuer without personal data."""
    parts: list[str] = []
    for attr in name:
        oid = attr.oid
        value = attr.value if isinstance(attr.value, str) else attr.value.hex()
        if oid == NameOID.COMMON_NAME:
            # A CN that is a hostname names a service; anything else may name a person.
            parts.append(f"CN={value}" if looks_like_hostname(value) else "CN=[redacted]")
        elif oid in _KEEP:
            parts.append(f"{_KEEP[oid]}={value}")
        # emailAddress, givenName, surname, UID, serialNumber, ...: dropped.
    return ", ".join(parts) if parts else "[redacted]"


def dn_hostnames(dn: str) -> list[str]:
    """Host names in the CN of a rendered subject or issuer (``CN=www.example.com, O=...``).
    Share mode pseudonymises them like scanned hosts: a leaf CN names an internal service."""
    return [cn for cn in _CN.findall(dn) if looks_like_hostname(cn)]


_CN = re.compile(r"(?:^|, )CN=([^,]+)")
WITHHELD = "[withheld in share mode]"


class Redactor:
    """Applies the share-mode pseudonyms. Standard redaction happens at collection time."""

    def __init__(self, mode: RedactionMode = RedactionMode.STANDARD, key: bytes | None = None):
        self.mode = mode
        self._key = key or b""

    @classmethod
    def for_mode(cls, mode: RedactionMode, key_path: Path | None = None) -> Redactor:
        if mode is RedactionMode.SHARE:
            if key_path is None:
                from spektri.core.paths import data_dir  # noqa: PLC0415 - avoid import cycle

                key_path = data_dir() / "redaction.key"
            return cls(mode, load_or_create_key(key_path))
        return cls(mode)

    def _pseudonym(self, prefix: str, value: str) -> str:
        digest = hmac.new(self._key, value.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{prefix}-{digest[:10]}"

    def person(self, value: str | None) -> str | None:
        """Owner and approver names are personal data: pseudonymise them in share mode."""
        if self.mode is not RedactionMode.SHARE or not value:
            return value
        return self._pseudonym("person", value.strip().lower())

    def host(self, value: str) -> str:
        if self.mode is not RedactionMode.SHARE or not value:
            return value
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return self._pseudonym("host", value.lower())
        return self._pseudonym("ip", value)

    def location(self, value: str) -> str:
        """Redact ``host:port`` or ``[v6]:port``; keep the port (it is not personal)."""
        if self.mode is not RedactionMode.SHARE:
            return value
        if value.startswith("["):
            host, _, rest = value[1:].partition("]")
            return f"{self.host(host)}{rest}"
        host, sep, port = value.rpartition(":")
        if sep and port.isdigit():
            return f"{self.host(host)}:{port}"
        return self.host(value)

    def free_text(self, value: str) -> str:
        """Text people typed (such as a risk-acceptance reason) can name anyone or
        anything, so no pattern can redact it reliably: share mode withholds it."""
        if self.mode is not RedactionMode.SHARE or not value:
            return value
        return WITHHELD

    def text(self, value: str, hosts: list[str]) -> str:
        """Replace every known host or IP inside free text."""
        if self.mode is not RedactionMode.SHARE:
            return value
        for host in sorted({h for h in hosts if h}, key=len, reverse=True):
            value = value.replace(host, self.host(host))
        return value

    def path(self, value: str, root: Path | None = None) -> str:
        path = Path(value)
        if root is not None:
            with contextlib.suppress(ValueError):
                path = path.relative_to(root)
        if self.mode is RedactionMode.SHARE:
            return self._pseudonym("path", str(path))
        return str(path)


def load_or_create_key(path: Path) -> bytes:
    if path.exists():
        return path.read_bytes()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = os.urandom(32)
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(key)
    return key
