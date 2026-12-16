"""Scope file and Scope Guard (spec 4.1, 7).

Nothing is probed unless it matches an approved, unexpired ``scope.yaml``. Internet
targets additionally need a DNS TXT record at ``_spektri-scope.<domain>``. It holds
either the scope hash (valid for that exact file) or ``spektri-key=ed25519:<key>``, the
public key that signed the scope file (valid for every scope that key signs, so it
survives renewals). Out-of-scope targets are refused, logged and never contacted.

The guard also keeps the set of (IP, port) pairs it approved. The single network
entry point (:mod:`spektri.core.net`) asks the guard before every connection, so a
collector cannot reach an address the guard did not approve.
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import ipaddress
import json
import re
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from spektri.core import dnstxt
from spektri.core.errors import ScopeFileError, ScopeViolation, TargetError
from spektri.core.textio import read_text

LARGE_SCOPE_ADDRESSES = 2**16  # larger than a /16 needs --confirm-large-scope
# Even with --confirm-large-scope, CIDRs are expanded into targets only up to this many
# addresses (a /12, or an IPv6 /108). Larger ranges, such as an IPv6 /64, can still
# authorize hosts named with --target.
MAX_ENUMERATED_ADDRESSES = 2**20
PROOF_LABEL = "_spektri-scope"
KEY_PREFIX = "ed25519:"
SIGNATURE_CONTEXT = b"spektri-scope-v1\x00"
SIGNATURE_FIELDS = frozenset({"signing_key", "signature"})
MAX_HOSTNAME = 253
_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")

PROTOCOLS = ("tls", "ssh", "smtp", "imap", "pop3", "ldap")
DEFAULT_PROTOCOL_BY_PORT = {
    22: "ssh",
    25: "smtp",
    587: "smtp",
    110: "pop3",
    143: "imap",
    389: "ldap",
}

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def protocol_for_port(port: int) -> str:
    return DEFAULT_PROTOCOL_BY_PORT.get(port, "tls")


def ip_literal(host: str) -> IpAddress | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def normalise_host(text: str, *, allow_wildcard: bool = False) -> str:
    """One spelling per host, so scope entries and targets compare equal.

    IP literals become their canonical form (``0:0::1`` -> ``::1``); names become
    lower-case ASCII (IDNA). Raises :class:`TargetError` for names that are not valid
    DNS names, such as empty or over-long labels.
    """
    host = text.strip().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    literal = ip_literal(host)
    if literal is not None:
        return str(literal)
    if not host:
        raise TargetError(f"empty host in {text!r}")
    labels = host.lower().split(".")
    ascii_labels: list[str] = []
    for label in labels:
        if allow_wildcard and "*" in label:
            check, ascii_label = label.replace("*", "a"), label
        else:
            try:
                ascii_label = label.encode("idna").decode("ascii") if label else ""
            except UnicodeError:
                raise TargetError(f"invalid host name {text!r}") from None
            check = ascii_label
        if not _LABEL.match(check):
            raise TargetError(
                f"invalid host name {text!r}: each label needs 1-63 letters, digits, "
                "hyphens or underscores"
            )
        ascii_labels.append(ascii_label)
    name = ".".join(ascii_labels)
    if len(name) > MAX_HOSTNAME:
        raise TargetError(f"host name {text[:40]!r}... is longer than {MAX_HOSTNAME} characters")
    return name


def host_port(host: str, port: int) -> str:
    """``host:port``, with IPv6 addresses in brackets."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


class EndpointSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str
    port: int = Field(ge=1, le=65535)
    protocol: str | None = None

    @field_validator("host")
    @classmethod
    def _normal_host(cls, value: str) -> str:
        return normalise_host(value)

    @field_validator("protocol")
    @classmethod
    def _known_protocol(cls, value: str | None) -> str | None:
        if value is not None and value not in PROTOCOLS:
            raise ValueError(f"protocol must be one of {', '.join(PROTOCOLS)}")
        return value


DEFAULT_PORT_BY_PROTOCOL = {
    "tls": 443,
    "ssh": 22,
    "smtp": 25,
    "imap": 143,
    "pop3": 110,
    "ldap": 389,
}


def parse_endpoint(text: str, default_port: int | None = None) -> EndpointSpec:
    """Parse ``host``, ``host:port``, ``[v6]:port`` or ``proto://host:port``."""
    original = text
    protocol: str | None = None
    text = text.strip()
    if "://" in text:
        protocol, text = text.split("://", 1)
        protocol = protocol.lower()
        if protocol not in PROTOCOLS:
            raise TargetError(
                f"unknown protocol in {original!r}; use one of {', '.join(PROTOCOLS)}"
            )
    fallback = default_port or DEFAULT_PORT_BY_PROTOCOL.get(protocol or "tls", 443)
    port_text = ""
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port_text = rest[1:] if rest.startswith(":") else ""
    elif text.count(":") == 1:
        host, port_text = text.split(":")
    else:
        host = text
    if not host.strip():
        raise TargetError(f"target {original!r} has no host")
    host = normalise_host(host)
    try:
        port = int(port_text) if port_text else fallback
        return EndpointSpec(host=host, port=port, protocol=protocol)
    except ValueError as exc:
        raise TargetError(
            f"cannot parse target {original!r}: expected HOST[:PORT] or proto://HOST:PORT"
        ) from exc


class Targets(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hosts: list[str] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)
    ports: list[Annotated[int, Field(ge=1, le=65535)]] = Field(default_factory=lambda: [443])
    endpoints: list[EndpointSpec | str] = Field(default_factory=list)

    @field_validator("cidrs")
    @classmethod
    def _valid_cidrs(cls, values: list[str]) -> list[str]:
        for value in values:
            ipaddress.ip_network(value, strict=False)
        return values

    @field_validator("hosts")
    @classmethod
    def _normal_hosts(cls, values: list[str]) -> list[str]:
        return [normalise_host(v, allow_wildcard=True) for v in values]

    @field_validator("endpoints")
    @classmethod
    def _valid_endpoints(cls, values: list[EndpointSpec | str]) -> list[EndpointSpec | str]:
        for value in values:
            if isinstance(value, str):
                parse_endpoint(value)  # validate; the file keeps its own spelling
        return values


class Exclusions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hosts: list[str] = Field(default_factory=list)  # names, wildcards or IP addresses
    cidrs: list[str] = Field(default_factory=list)

    @field_validator("hosts")
    @classmethod
    def _normal_hosts(cls, values: list[str]) -> list[str]:
        return [normalise_host(v, allow_wildcard=True) for v in values]

    @field_validator("cidrs")
    @classmethod
    def _valid_cidrs(cls, values: list[str]) -> list[str]:
        for value in values:
            ipaddress.ip_network(value, strict=False)
        return values


class ScopeFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = 1
    name: str
    approver: str = Field(min_length=1)
    ticket: str = Field(min_length=1)
    valid_from: date
    valid_until: date
    targets: Targets
    exclude: Exclusions = Field(default_factory=Exclusions)
    # Optional: the key that signed this scope ("ed25519:<base64>") and its signature.
    signing_key: str | None = None
    signature: str | None = None

    def canonical_json(self) -> bytes:
        """The scope's content without its signature: what the hash and signature cover."""
        data = self.model_dump(mode="json", exclude=set(SIGNATURE_FIELDS))
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sha256(self) -> str:
        return hashlib.sha256(self.canonical_json()).hexdigest()


def load_scope(path: Path) -> ScopeFile:
    try:
        raw = read_text(path)
    except OSError as exc:
        raise ScopeFileError(f"cannot read scope file {path}: {exc}") from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ScopeFileError(f"scope file {path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ScopeFileError(f"scope file {path} must be a mapping")
    try:
        return ScopeFile.model_validate(data)
    except ValidationError as exc:
        raise ScopeFileError(f"scope file {path} is invalid:\n{exc}") from exc


def default_scope(
    name: str,
    approver: str,
    ticket: str,
    hosts: Iterable[str] = (),
    cidrs: Iterable[str] = (),
    ports: Iterable[int] = (443,),
    endpoints: Iterable[str] = (),
    validity_days: int = 30,
    today: date | None = None,
) -> ScopeFile:
    start = today or datetime.now(UTC).date()
    return ScopeFile(
        name=name,
        approver=approver,
        ticket=ticket,
        valid_from=start,
        valid_until=start + timedelta(days=validity_days),
        targets=Targets(
            hosts=list(hosts), cidrs=list(cidrs), ports=list(ports), endpoints=list(endpoints)
        ),
    )


def dump_scope(scope: ScopeFile) -> str:
    header = (
        "# Spektri scope file. Every target must match this file before it is probed.\n"
        f"# Internet targets also need a DNS TXT record at {PROOF_LABEL}.<domain>.\n"
        "# Show the record with: spektri scope hash\n"
    )
    if scope.signature:
        header += (
            "# This file is signed: edit it only with 'spektri scope renew' or re-sign it\n"
            "# afterwards with 'spektri scope sign'.\n"
        )
    data = scope.model_dump(mode="json")
    for name in SIGNATURE_FIELDS:
        if data.get(name) is None:
            data.pop(name, None)
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    return header + body


def scope_signer(scope: ScopeFile) -> tuple[str | None, str | None]:
    """(the signing key if the signature verifies, a problem to report if it does not)."""
    if not scope.signing_key and not scope.signature:
        return None, None
    if not scope.signing_key or not scope.signature:
        return None, "the scope has a signing key or a signature, but not both"
    if not scope.signing_key.startswith(KEY_PREFIX):
        return None, "the scope's signing key is not an ed25519 key"
    try:
        raw = base64.b64decode(scope.signing_key[len(KEY_PREFIX) :], validate=True)
        signature = base64.b64decode(scope.signature, validate=True)
        Ed25519PublicKey.from_public_bytes(raw).verify(
            signature, SIGNATURE_CONTEXT + scope.canonical_json()
        )
    except (ValueError, binascii.Error, InvalidSignature):
        return None, "the scope was changed after it was signed (the signature does not match)"
    return scope.signing_key, None


@dataclass(frozen=True)
class AuthorizedEndpoint:
    host: str  # as named in scope (hostname or IP text)
    ip: str  # the single address Spektri will connect to
    port: int
    protocol: str
    exposure_hint: str  # internet / internal / isolated, from the address class

    @property
    def sni(self) -> str | None:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return self.host
        return None

    @property
    def location(self) -> str:
        return host_port(self.host, self.port)


def classify_address(ip: IpAddress) -> str:
    if ip.is_loopback or ip.is_link_local:
        return "isolated"
    if ip.is_global:
        return "internet"
    return "internal"


Resolver = Callable[[str], list[str]]


def system_resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for family, *_rest, sockaddr in infos:
        if family in (socket.AF_INET, socket.AF_INET6):
            addr = str(sockaddr[0])
            if addr not in addresses:
                addresses.append(addr)
    # Prefer IPv4 for predictability, keep IPv6 as fallback.
    return sorted(addresses, key=lambda a: ":" in a)


@dataclass
class ScopeGuard:
    scope: ScopeFile
    resolver: Resolver = system_resolve
    txt_resolver: dnstxt.TxtResolver = dnstxt.lookup_txt
    today: date | None = None
    confirm_large_scope: bool = False
    _approved: set[tuple[str, int]] = field(default_factory=set)
    _proof_cache: dict[str, bool] = field(default_factory=dict)
    refused: list[tuple[str, str]] = field(default_factory=list)
    signer: str | None = field(init=False, default=None)
    signature_problem: str | None = field(init=False, default=None)

    def __post_init__(self) -> None:
        # A broken signature only withdraws the DNS key proof; hash proof still works.
        self.signer, self.signature_problem = scope_signer(self.scope)
        self._networks: list[IpNetwork] = [
            ipaddress.ip_network(c, strict=False) for c in self.scope.targets.cidrs
        ]
        # An IP address under exclude.hosts excludes that address, exactly like a /32.
        self._excluded: list[IpNetwork] = [
            ipaddress.ip_network(c, strict=False) for c in self.scope.exclude.cidrs
        ] + [ipaddress.ip_network(h) for h in self.scope.exclude.hosts if ip_literal(h)]
        # An IP address under targets.hosts approves that address, exactly like a /32.
        self._listed_ips: set[str] = {h for h in self.scope.targets.hosts if ip_literal(h)}
        # Endpoints listed one by one authorize exactly that host and port (and protocol).
        self._endpoints: dict[tuple[str, int], EndpointSpec] = {}
        for item in self.scope.targets.endpoints:
            spec = parse_endpoint(item) if isinstance(item, str) else item
            self._endpoints[(spec.host, spec.port)] = spec
        self.check_file()

    @property
    def scope_sha256(self) -> str:
        return self.scope.sha256()

    # -- whole-file checks -------------------------------------------------------------
    def check_file(self) -> None:
        today = self.today or datetime.now(UTC).date()
        if self.scope.valid_until < self.scope.valid_from:
            raise ScopeFileError("scope file valid_until is before valid_from")
        if today < self.scope.valid_from:
            raise ScopeFileError(f"scope file is not valid until {self.scope.valid_from}")
        if today > self.scope.valid_until:
            raise ScopeFileError(
                f"scope file expired on {self.scope.valid_until}; renew the approval"
            )
        if not self.scope.approver.strip() or not self.scope.ticket.strip():
            raise ScopeFileError("scope file needs an approver and a ticket")
        if not self.scope.targets.ports and not self.scope.targets.endpoints:
            raise ScopeFileError("scope file must list at least one allowed port or endpoint")
        size = sum(n.num_addresses for n in self._networks)
        if size > LARGE_SCOPE_ADDRESSES and not self.confirm_large_scope:
            raise ScopeFileError(
                f"scope covers {size} addresses (more than a /16); "
                "re-run with --confirm-large-scope if this is intended"
            )

    # -- per-target checks -------------------------------------------------------------
    def _host_listed(self, host: str) -> bool:
        return any(_host_matches(host, pattern) for pattern in self.scope.targets.hosts)

    def _host_excluded(self, host: str) -> bool:
        return any(_host_matches(host, pattern) for pattern in self.scope.exclude.hosts)

    def _ip_in_scope(self, ip: IpAddress) -> bool:
        return str(ip) in self._listed_ips or any(
            ip in net for net in self._networks if net.version == ip.version
        )

    def _ip_excluded(self, ip: IpAddress) -> bool:
        return any(ip in net for net in self._excluded if net.version == ip.version)

    def _refuse(self, target: str, reason: str) -> ScopeViolation:
        self.refused.append((target, reason))
        return ScopeViolation(f"{target}: {reason}")

    def authorize(self, host: str, port: int, protocol: str | None = None) -> AuthorizedEndpoint:
        """Approve one endpoint or raise :class:`ScopeViolation`. Never connects."""
        try:
            host = normalise_host(host)
        except TargetError as exc:
            raise self._refuse(host_port(host.strip(), port), str(exc)) from None
        target = host_port(host, port)
        explicit = self._endpoints.get((host, port))
        proto = protocol or (explicit.protocol if explicit else None) or protocol_for_port(port)
        if proto not in PROTOCOLS:
            raise self._refuse(target, f"unknown protocol {proto!r}")
        if explicit and explicit.protocol and explicit.protocol != proto:
            raise self._refuse(target, f"scope allows this endpoint only as {explicit.protocol}")
        if port not in self.scope.targets.ports and not explicit:
            raise self._refuse(target, f"port {port} is not in the scope's allowed ports")
        try:
            literal: IpAddress | None = ipaddress.ip_address(host)
        except ValueError:
            literal = None

        if literal is not None:
            if self._ip_excluded(literal):
                raise self._refuse(target, "address is excluded by scope")
            if not explicit and not self._ip_in_scope(literal):
                raise self._refuse(target, "address is not listed in scope hosts or CIDRs")
            exposure = classify_address(literal)
            if exposure == "internet":
                raise self._refuse(
                    target,
                    "public IP literals need a DNS-verified hostname; list the hostname "
                    "in scope and publish the TXT record that `spektri scope hash` prints",
                )
            ip = literal
        else:
            if self._host_excluded(host):
                raise self._refuse(target, "host is excluded by scope")
            try:
                addresses = self.resolver(host)
            except (OSError, UnicodeError) as exc:
                raise self._refuse(target, f"cannot resolve host: {exc}") from exc
            if not addresses:
                raise self._refuse(target, "host does not resolve")
            parsed = [ipaddress.ip_address(a) for a in addresses]
            listed = bool(explicit) or self._host_listed(host)
            candidates = [a for a in parsed if not self._ip_excluded(a)]
            if not listed:
                candidates = [a for a in candidates if self._ip_in_scope(a)]
            if not candidates:
                reason = (
                    "every resolved address is excluded by scope"
                    if listed
                    else "host is not listed and does not resolve into a scope CIDR"
                )
                raise self._refuse(target, reason)
            ip = candidates[0]
            exposure = classify_address(ip)
            if exposure == "internet" and not self.has_dns_proof(host):
                raise self._refuse(target, self._missing_proof_reason(host))
        endpoint = AuthorizedEndpoint(
            host=host, ip=str(ip), port=port, protocol=proto, exposure_hint=exposure
        )
        self._approved.add((endpoint.ip, port))
        return endpoint

    def _missing_proof_reason(self, host: str) -> str:
        # Name the real record names: the host itself or any parent domain the owner controls.
        names = ", ".join(f"{PROOF_LABEL}.{domain}" for domain in _proof_domains(host))
        if self.signer:
            return (
                f'internet target lacks DNS proof: publish a TXT record "spektri-key='
                f'{self.signer}" at one of: {names} (it stays valid when the scope is '
                "renewed; `spektri scope hash` prints it)"
            )
        reason = (
            f'internet target lacks DNS proof: publish a TXT record "spektri-scope='
            f'{self.scope_sha256}" at one of: {names} '
            "(the record changes whenever the scope file changes; "
            "`spektri scope hash` prints it)"
        )
        if self.signature_problem:
            reason += f". A key record does not apply: {self.signature_problem}"
        return reason

    def has_dns_proof(self, host: str) -> bool:
        for domain in _proof_domains(host):
            if domain not in self._proof_cache:
                try:
                    records = self.txt_resolver(f"{PROOF_LABEL}.{domain}")
                except (OSError, ValueError):
                    records = []
                except Exception:
                    records = []
                self._proof_cache[domain] = any(
                    _txt_has_hash(r, self.scope_sha256)
                    or (self.signer is not None and _txt_has_key(r, self.signer))
                    for r in records
                )
            if self._proof_cache[domain]:
                return True
        return False

    def assert_connect_allowed(self, ip: str, port: int) -> None:
        """The last check before any socket opens (the egress guard)."""
        if (ip, port) not in self._approved:
            raise ScopeViolation(f"egress to {ip}:{port} was not approved by the scope guard")

    # -- expansion ---------------------------------------------------------------------
    def planned_targets(self) -> list[EndpointSpec]:
        """Every endpoint the scope asks to scan: endpoints, hosts x ports, CIDRs x ports."""
        total = sum(n.num_addresses for n in self._networks)
        if total > MAX_ENUMERATED_ADDRESSES:
            raise ScopeFileError(
                f"the scope's CIDRs hold {total} addresses; Spektri expands at most "
                f"{MAX_ENUMERATED_ADDRESSES} (a /12, or an IPv6 /108) into targets. "
                "Name the targets with --target, or split the scope."
            )
        specs: list[EndpointSpec] = []
        seen: set[tuple[str, int]] = set()

        def add(spec: EndpointSpec) -> None:
            if (spec.host, spec.port) not in seen:
                seen.add((spec.host, spec.port))
                specs.append(spec)

        for item in self.scope.targets.endpoints:
            add(parse_endpoint(item) if isinstance(item, str) else item)
        for host in self.scope.targets.hosts:
            if "*" in host:
                continue  # wildcards authorize names; they cannot be enumerated
            for port in self.scope.targets.ports:
                add(EndpointSpec(host=host, port=port))
        for net in self._networks:
            hosts: Iterable[IpAddress] = net.hosts() if net.num_addresses > 2 else net
            for ip in hosts:
                if self._ip_excluded(ip):
                    continue
                for port in self.scope.targets.ports:
                    add(EndpointSpec(host=str(ip), port=port))
        return specs


def _host_matches(host: str, pattern: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and host != pattern[2:]
    return fnmatch.fnmatchcase(host, pattern) if "*" in pattern else host == pattern


def proof_names(scope: ScopeFile) -> list[str]:
    """The names to publish the DNS proof under: every named host and endpoint in the
    scope. IP literals and single-label names are left out; they cannot carry a record."""
    names: set[str] = set()
    for host in scope.targets.hosts:
        names.add(host.removeprefix("*."))
    for endpoint in scope.targets.endpoints:
        spec = endpoint if isinstance(endpoint, EndpointSpec) else parse_endpoint(endpoint)
        names.add(spec.host)
    return sorted(n for n in names if "." in n and ip_literal(n) is None)


def proof_record(name: str, scope_hash: str) -> str:
    return f'{PROOF_LABEL}.{name}. IN TXT "spektri-scope={scope_hash}"'


def key_record(name: str, signing_key: str) -> str:
    return f'{PROOF_LABEL}.{name}. IN TXT "spektri-key={signing_key}"'


def preferred_records(scope: ScopeFile) -> list[str]:
    """The DNS records to publish: the key record for a signed scope (it survives
    renewals), else the hash record for this exact file."""
    signer, _ = scope_signer(scope)
    if signer:
        return [key_record(name, signer) for name in proof_names(scope)]
    digest = scope.sha256()
    return [proof_record(name, digest) for name in proof_names(scope)]


def _proof_domains(host: str) -> list[str]:
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)] or [host]


def _txt_has_key(record: str, signing_key: str) -> bool:
    # Base64 is case-sensitive: compare exactly, token by token.
    return f"spektri-key={signing_key}" in re.split(r"[\s;]+", record.strip())


def _txt_has_hash(record: str, scope_hash: str) -> bool:
    record = record.strip().lower()
    return record == scope_hash or f"spektri-scope={scope_hash}" in record


def scope_summary(scope: ScopeFile) -> dict[str, Any]:
    return {
        "name": scope.name,
        "approver": scope.approver,
        "ticket": scope.ticket,
        "valid_from": scope.valid_from.isoformat(),
        "valid_until": scope.valid_until.isoformat(),
        "hosts": len(scope.targets.hosts),
        "cidrs": len(scope.targets.cidrs),
        "ports": scope.targets.ports,
        "endpoints": len(scope.targets.endpoints),
        "sha256": scope.sha256(),
    }
