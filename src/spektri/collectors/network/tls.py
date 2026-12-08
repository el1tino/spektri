"""TLS collector: hybrid group probe, versions, cipher suites and certificate chain (spec 4.4).

Per endpoint, in the default mode:

1. One TLS 1.3 ClientHello offering every group in modern-client order with an empty
   key_share. The HelloRetryRequest names the group a modern client gets.
2. The remaining post-quantum groups are enumerated the same way, one HRR per group.
   ``--deep`` also enumerates the remaining classical groups.
3. One ordinary stdlib-ssl handshake reads the certificate chain, then closes.
4. Two legacy hellos check TLS 1.2 and TLS 1.1/1.0 support.

Every probe stops at the ServerHello, the HelloRetryRequest or the certificate chain.
"""

from __future__ import annotations

import asyncio
import ssl
import warnings
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

from spektri.collectors.base import Collector, CollectorContext
from spektri.collectors.network import starttls, x509info
from spektri.collectors.network.tls_constants import (
    CLASSICAL_TLS13_GROUPS,
    HYBRID_GROUPS,
    PQ_GROUPS,
    TLS10,
    TLS11,
    TLS12,
    TLS13,
    TLS13_OFFER_ORDER,
    alert_name,
    group_name,
    suite_name,
    version_name,
)
from spektri.collectors.network.tls_wire import (
    ProbeResponse,
    build_client_hello,
    legacy_client_hello,
    read_server_response,
)
from spektri.core.errors import ParseError, ScopeViolation
from spektri.core.models import Observation, Role
from spektri.core.net import open_connection
from spektri.core.scope import AuthorizedEndpoint

MAX_GROUP_PROBES = 24
MAX_PARALLEL_ENDPOINTS = 64


class EndpointUnavailable(Exception):
    def __init__(self, status: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


@dataclass
class TLSResult:
    tls13: bool = False
    tls13_refusal: str = ""
    negotiated_group: int | None = None
    supported_groups: list[int] = field(default_factory=list)
    enumerated: str = "pq"
    tls13_suite: int | None = None
    versions: dict[int, int | None] = field(default_factory=dict)  # version -> suite
    chain: list[x509info.CertInfo] = field(default_factory=list)
    chain_source: str = ""
    stdlib_version: str | None = None
    stdlib_cipher: str | None = None
    legacy_kex: str | None = None  # TLS <= 1.2 only: group from ServerKeyExchange
    legacy_kex_version: int | None = None
    chain_error: str = ""  # why the certificate chain could not be described
    probes: int = 0


def chain_context() -> ssl.SSLContext:
    """A client context that observes any chain: no verification, legacy allowed."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            # Observing a legacy server's chain needs TLS 1.0; nothing is sent over it.
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):  # pragma: no cover - depends on the OpenSSL build
        pass
    return ctx


# Python 3.13 added get_unverified_chain(); earlier versions expose only the leaf.
FULL_CHAIN = hasattr(ssl.SSLObject, "get_unverified_chain")


def _chain_ders(writer: asyncio.StreamWriter) -> list[bytes]:
    sslobj = writer.get_extra_info("ssl_object")
    if sslobj is None:
        return []
    get_chain = getattr(sslobj, "get_unverified_chain", None)  # Python 3.13+
    if get_chain is not None:
        chain = get_chain() or []
        return [bytes(c) for c in chain if isinstance(c, (bytes, bytearray))]  # DER
    leaf = sslobj.getpeercert(binary_form=True)
    return [leaf] if leaf else []


class TLSCollector(Collector):
    name: ClassVar[str] = "tls"
    kind: ClassVar[str] = "network"
    version: ClassVar[str] = "0.1.0"
    protocols: ClassVar[tuple[str, ...]] = ("tls", "smtp", "imap", "pop3", "ldap")

    def required_permissions(self) -> list[str]:
        return [
            "Outbound TCP connections to endpoints approved by the scope file only",
            "No credentials; probes stop at the ServerHello or certificate chain",
        ]

    def data_classes_touched(self) -> frozenset[str]:
        return frozenset({"public_cert", "tls_handshake_metadata"})

    async def collect(
        self, targets: Sequence[AuthorizedEndpoint], ctx: CollectorContext
    ) -> AsyncIterator[Observation]:
        gate = asyncio.Semaphore(MAX_PARALLEL_ENDPOINTS)

        async def run(target: AuthorizedEndpoint) -> list[Observation]:
            async with gate:
                if ctx.cancel.is_set():
                    return []
                return await self.scan_endpoint(target, ctx)

        tasks = [asyncio.create_task(run(t)) for t in targets]
        try:
            for done in asyncio.as_completed(tasks):
                for observation in await done:
                    yield observation
        finally:
            for task in tasks:
                task.cancel()

    # -- per endpoint -------------------------------------------------------------------
    async def scan_endpoint(
        self, ep: AuthorizedEndpoint, ctx: CollectorContext
    ) -> list[Observation]:
        try:
            result = await self.probe(ep, ctx)
        except EndpointUnavailable as exc:
            ctx.record_coverage(self.name, ep.location, exc.status, exc.detail)
            return []
        except ScopeViolation:
            raise
        except ParseError as exc:
            ctx.record_coverage(self.name, ep.location, "error", f"unparseable response: {exc}")
            return []
        except Exception as exc:  # one endpoint must never abort the whole scan
            ctx.record_coverage(
                self.name, ep.location, "error", f"internal error: {type(exc).__name__}: {exc}"
            )
            return []
        observations = self.observations(ep, result, ctx.run_id)
        detail = (
            f"{len(observations)} observations, {result.probes} connections, "
            f"TLS 1.3 {'yes' if result.tls13 else 'no'}"
        )
        if result.chain_error:
            detail += f"; certificate chain unreadable: {result.chain_error}"
        elif not result.chain:
            detail += "; certificate chain not read"
        elif not FULL_CHAIN:
            detail += "; leaf certificate only (Python 3.13+ reads the full chain)"
        ctx.record_coverage(self.name, ep.location, "ok", detail)
        return observations

    async def _raw(
        self,
        ep: AuthorizedEndpoint,
        ctx: CollectorContext,
        hello: bytes,
        result: TLSResult,
        want_certificates: bool = False,
        want_key_exchange: bool = False,
    ) -> ProbeResponse:
        preamble = starttls.PREAMBLES.get(ep.protocol)
        result.probes += 1
        try:
            async with open_connection(ep, ctx.guard, ctx.rate_limiter, preamble=preamble) as (
                reader,
                writer,
            ):
                writer.write(hello)
                await writer.drain()
                return await asyncio.wait_for(
                    read_server_response(
                        reader,
                        want_certificates=want_certificates,
                        want_key_exchange=want_key_exchange,
                    ),
                    ctx.timeout,
                )
        except starttls.StartTLSRefused as exc:
            raise EndpointUnavailable("no-starttls", str(exc)) from exc
        except TimeoutError as exc:
            raise EndpointUnavailable("timeout", "no answer within the timeout") from exc
        except ConnectionRefusedError as exc:
            raise EndpointUnavailable("unreachable", "connection refused") from exc
        except ConnectionResetError:
            return ProbeResponse("closed", detail="connection reset")
        except OSError as exc:
            raise EndpointUnavailable("unreachable", str(exc) or type(exc).__name__) from exc

    async def _hrr(
        self,
        ep: AuthorizedEndpoint,
        ctx: CollectorContext,
        groups: Sequence[int],
        result: TLSResult,
    ) -> ProbeResponse:
        hello = build_client_hello(server_name=ep.sni, groups=groups)
        return await self._raw(ep, ctx, hello, result)

    @staticmethod
    def _selected(resp: ProbeResponse, offered: Sequence[int]) -> int | None:
        sh = resp.server_hello
        if resp.kind in ("hrr", "server_hello") and sh is not None and sh.version >= TLS13:
            group = sh.selected_group
            if group in offered:
                return group
        return None

    async def _enumerate(
        self,
        ep: AuthorizedEndpoint,
        ctx: CollectorContext,
        candidates: list[int],
        result: TLSResult,
    ) -> None:
        remaining = [g for g in candidates if g not in result.supported_groups]
        while remaining and result.probes < MAX_GROUP_PROBES and not ctx.cancel.is_set():
            try:
                resp = await self._hrr(ep, ctx, remaining, result)
            except EndpointUnavailable:
                return  # a server that stalls on a narrower offer ends the enumeration
            group = self._selected(resp, remaining)
            if group is None:
                return
            result.supported_groups.append(group)
            remaining.remove(group)

    async def probe(self, ep: AuthorizedEndpoint, ctx: CollectorContext) -> TLSResult:
        result = TLSResult(enumerated="all" if ctx.deep else "pq")

        first = await self._hrr(ep, ctx, TLS13_OFFER_ORDER, result)
        if first.kind == "not_tls":
            raise EndpointUnavailable("not-tls", first.detail or "the service does not speak TLS")
        group = self._selected(first, TLS13_OFFER_ORDER)
        if group is not None:
            result.tls13 = True
            result.negotiated_group = group
            result.supported_groups.append(group)
            assert first.server_hello is not None
            result.tls13_suite = first.server_hello.cipher_suite
            await self._enumerate(ep, ctx, list(PQ_GROUPS), result)
            if ctx.deep:
                await self._enumerate(ep, ctx, list(CLASSICAL_TLS13_GROUPS), result)
        else:
            result.tls13_refusal = (
                alert_name(first.alert) if first.alert is not None else first.kind
            )

        await self._fetch_chain(ep, ctx, result)
        await self._probe_versions(ep, ctx, result)
        if result.tls13:
            result.versions[TLS13] = result.tls13_suite
        if not result.versions:
            raise EndpointUnavailable("error", "no TLS version could be negotiated")
        return result

    async def _fetch_chain(
        self, ep: AuthorizedEndpoint, ctx: CollectorContext, result: TLSResult
    ) -> None:
        preamble = starttls.PREAMBLES.get(ep.protocol)
        result.probes += 1
        try:
            async with open_connection(
                ep, ctx.guard, ctx.rate_limiter, preamble=preamble, tls=chain_context()
            ) as (_reader, writer):
                ders = _chain_ders(writer)
                sslobj = writer.get_extra_info("ssl_object")
                if sslobj is not None:
                    result.stdlib_version = sslobj.version()
                    cipher = sslobj.cipher()
                    result.stdlib_cipher = cipher[0] if cipher else None
        except (OSError, ssl.SSLError, TimeoutError, starttls.StartTLSRefused, ParseError):
            return  # the legacy probe may still deliver the chain in plaintext
        if ders:
            try:
                result.chain = x509info.describe_chain(ders, ep.sni)
                result.chain_source = "handshake"
            except ParseError as exc:
                result.chain_error = str(exc)

    async def _probe_versions(
        self, ep: AuthorizedEndpoint, ctx: CollectorContext, result: TLSResult
    ) -> None:
        async def legacy(max_version: int) -> tuple[int, int] | None:
            want = not result.chain
            want_kex = not result.tls13 and result.legacy_kex is None
            try:
                resp = await self._raw(
                    ep,
                    ctx,
                    legacy_client_hello(ep.sni, max_version),
                    result,
                    want_certificates=want,
                    want_key_exchange=want_kex,
                )
            except EndpointUnavailable:
                return None  # many servers drop legacy hellos silently
            sh = resp.server_hello
            if sh is None or sh.version > max_version or sh.version < TLS10:
                return None
            if want_kex and resp.key_exchange:
                result.legacy_kex = resp.key_exchange
                result.legacy_kex_version = sh.version
            if want and resp.certificates:
                try:
                    result.chain = x509info.describe_chain(resp.certificates, ep.sni)
                    result.chain_source = "plaintext-tls12"
                    result.chain_error = ""
                except ParseError as exc:
                    result.chain_error = str(exc)
            return sh.version, sh.cipher_suite

        got = await legacy(TLS12)
        if got:
            result.versions[got[0]] = got[1]
        got = await legacy(TLS11)
        if got:
            result.versions[got[0]] = got[1]
            if got[0] == TLS11:
                older = await legacy(TLS10)
                if older:
                    result.versions[older[0]] = older[1]

    # -- observations -------------------------------------------------------------------
    def observations(self, ep: AuthorizedEndpoint, r: TLSResult, run_id: str) -> list[Observation]:
        obs: list[Observation] = []

        def add(role: Role, raw: str, params: dict[str, Any], evidence: str) -> None:
            obs.append(
                Observation(
                    run_id=run_id,
                    collector=self.name,
                    location=ep.location,
                    host=ep.host,
                    port=ep.port,
                    protocol="tls",
                    role=role,
                    raw_name=raw,
                    params=params,
                    evidence=evidence,
                )
            )

        max_version = max(r.versions) if r.versions else None
        for version, suite in sorted(r.versions.items(), reverse=True):
            add(
                Role.PROTOCOL,
                version_name(version),
                {
                    "max": version == max_version,
                    "primary": version == max_version,
                    "transport": ep.protocol,
                },
                f"server accepts {version_name(version)}",
            )
            if suite is not None:
                add(
                    Role.CIPHER,
                    suite_name(suite),
                    {"version": version_name(version), "primary": version == max_version},
                    f"{version_name(version)} cipher suite chosen for a modern client offer",
                )

        hybrid_supported = any(g in HYBRID_GROUPS for g in r.supported_groups)
        for group in r.supported_groups:
            negotiated = group == r.negotiated_group
            add(
                Role.KEY_EXCHANGE,
                group_name(group),
                {
                    "negotiated": negotiated,
                    "primary": negotiated,
                    "codepoint": f"0x{group:04x}",
                    "hybrid_supported": hybrid_supported,
                    "enumerated": r.enumerated,
                    "supported_groups": [group_name(g) for g in r.supported_groups],
                },
                ("HelloRetryRequest selected " if negotiated else "server also accepts ")
                + group_name(group),
            )

        if not r.tls13 and r.legacy_kex and r.legacy_kex_version is not None:
            add(
                Role.KEY_EXCHANGE,
                r.legacy_kex,
                {
                    "negotiated": True,
                    "primary": True,
                    "hybrid_supported": False,
                    "enumerated": "none",
                    "version": version_name(r.legacy_kex_version),
                    "supported_groups": [r.legacy_kex],
                },
                f"{version_name(r.legacy_kex_version)} ServerKeyExchange uses {r.legacy_kex}; "
                "hybrid post-quantum groups need TLS 1.3",
            )

        for cert in r.chain:
            params = cert.params()
            params["chain_source"] = r.chain_source if cert.source == "server" else "trust-store"
            params["primary"] = True
            size = f"{cert.key_bits}-bit " if cert.key_bits and not cert.curve else ""
            add(
                Role.CERTIFICATE,
                cert.key_algorithm,
                params,
                f"{'CA' if cert.is_ca else 'leaf'} certificate #{cert.position} "
                f"{cert.subject}: {size}{cert.key_algorithm} key, "
                f"sha256 {cert.fingerprint_sha256[:16]}",
            )
            if cert.signature_hash and not cert.self_signed:
                add(
                    Role.HASH,
                    cert.signature_hash,
                    {
                        "usage": "certificate-signature",
                        "position": cert.position,
                        "fingerprint_sha256": cert.fingerprint_sha256,
                        "primary": True,
                        "signature_algorithm": cert.signature_algorithm,
                    },
                    f"certificate #{cert.position} signed with {cert.signature_algorithm}",
                )
        return obs
