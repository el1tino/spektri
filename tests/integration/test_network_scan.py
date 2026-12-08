"""End-to-end scans against loopback servers (spec 12, v0.1 acceptance criteria).

The lab in ``lab/`` covers servers this suite cannot build with the standard library
(ML-KEM-only nginx, strongSwan, Dropbear, Postfix); these tests cover the rest on every
commit without Docker.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import socket
import ssl
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from conftest import AS_OF
from spektri.collectors.base import CollectorContext, builtin_collectors
from spektri.collectors.network import x509info
from spektri.collectors.network.tls import TLSCollector
from spektri.core import net
from spektri.core.audit import AuditLog
from spektri.core.errors import ParseError
from spektri.core.models import Observation, Role
from spektri.core.ratelimit import RateLimiter, RateLimits
from spektri.core.scope import ScopeGuard, default_scope, parse_endpoint
from spektri.core.store import Store
from spektri.policy.effective import EffectivePolicy
from spektri.policy.loader import LoadedPolicy
from spektri.runner import ScanOptions, ScanOutcome, authorize_all, collect, run_network_scan
from support import (
    CLASSIC_KEX,
    OPENSSH_96,
    PKI,
    SERVER_HAS_MLKEM,
    SMTPServer,
    SSHServer,
    TLSServer,
    _Server,
    requires_full_chain,
    requires_mlkem,
    running,
    tls_context,
)

pytestmark = pytest.mark.network
FAST = RateLimits(rate=200, per_host=1, timeout=3, jitter=0)


@dataclass
class Scan:
    outcome: ScanOutcome
    store: Store
    guard: ScopeGuard

    def observations(self, location: str) -> list[Observation]:
        return [
            o for o in self.store.get_observations(self.outcome.run.id) if o.location == location
        ]

    def rules(self, location: str) -> set[str]:
        return {f.rule_id for f in self.outcome.findings if f.location == location}

    def negotiated(self, location: str) -> str | None:
        return next(
            (
                o.raw_name
                for o in self.observations(location)
                if o.role is Role.KEY_EXCHANGE and o.params.get("negotiated")
            ),
            None,
        )

    def coverage(self, location: str) -> str:
        return next(c.status for c in self.outcome.coverage if c.location == location)


@pytest.fixture
def scan(
    tmp_path: Path, loaded_policy: LoadedPolicy, effective: EffectivePolicy
) -> Iterator[object]:
    stores: list[Store] = []

    def run(
        endpoints: list[str], *, extra_targets: list[str] | None = None, limits: RateLimits = FAST
    ) -> Scan:
        scope = default_scope(
            "it",
            "Lab Owner",
            "LAB-1",
            endpoints=endpoints,
            ports=[443],
            validity_days=30,
            today=AS_OF,
        )
        guard = ScopeGuard(scope, today=AS_OF)
        store = Store(tmp_path / f"db{len(stores)}.sqlite")
        stores.append(store)
        specs = [parse_endpoint(e) for e in endpoints + (extra_targets or [])]
        options = ScanOptions(limits=limits, accept_load=True, as_of=AS_OF)
        outcome = run_network_scan(
            store, guard, specs, loaded_policy, effective, options, AuditLog(store)
        )
        return Scan(outcome, store, guard)

    yield run
    for store in stores:
        store.close()


@requires_mlkem
def test_hybrid_and_classical_tls_are_told_apart(scan, pki_p384: PKI) -> None:  # type: ignore[no-untyped-def]
    hybrid = TLSServer(context=tls_context(pki_p384))
    classical = TLSServer(host="127.0.0.2", context=tls_context(pki_p384, curve="X25519"))
    with running(hybrid, classical):
        result = scan([f"tls://{hybrid.endpoint}", f"tls://{classical.endpoint}"])
    assert result.negotiated(hybrid.endpoint) == "X25519MLKEM768"
    assert "SPK-TLS-KEX-001" not in result.rules(hybrid.endpoint)
    assert result.negotiated(classical.endpoint) == "x25519"
    assert "SPK-TLS-KEX-001" in result.rules(classical.endpoint)
    kex = next(
        f
        for f in result.outcome.findings
        if f.location == classical.endpoint and f.rule_id == "SPK-TLS-KEX-001"
    )
    assert kex.factors.V == 0.85 and kex.factors.D == 0.5


@requires_full_chain
def test_p256_ca_is_p1_and_p384_ca_is_not(scan, pki_p256: PKI, pki_p384: PKI) -> None:  # type: ignore[no-untyped-def]
    p256 = TLSServer(context=tls_context(pki_p256))
    p384 = TLSServer(host="127.0.0.2", context=tls_context(pki_p384))
    with running(p256, p384):
        result = scan([f"tls://{p256.endpoint}", f"tls://{p384.endpoint}"])
    p256_ca = [
        f
        for f in result.outcome.findings
        if f.location == p256.endpoint and f.rule_id == "SPK-PKI-001"
    ]
    assert len(p256_ca) == 1 and p256_ca[0].priority.value == "P1"
    assert p256_ca[0].deadline == dt.date(2027, 3, 15)
    assert "SPK-PKI-001" not in result.rules(p384.endpoint)
    certs = [o for o in result.observations(p256.endpoint) if o.role is Role.CERTIFICATE]
    assert {o.params["position"] for o in certs} == {0, 1}
    assert all("PRIVATE KEY" not in str(o.params) for o in certs)


def test_tls12_only_server_reports_version_and_key_exchange(scan, pki_rsa: PKI) -> None:  # type: ignore[no-untyped-def]
    legacy = TLSServer(
        context=tls_context(pki_rsa, curve="prime256v1", max_version=ssl.TLSVersion.TLSv1_2)
    )
    with running(legacy):
        result = scan([f"tls://{legacy.endpoint}"])
    assert result.negotiated(legacy.endpoint) == "secp256r1"
    assert {"SPK-TLS-VER-002", "SPK-TLS-KEX-001", "SPK-PKI-002"} <= result.rules(legacy.endpoint)


def test_pq_and_classical_ssh_are_told_apart(scan) -> None:  # type: ignore[no-untyped-def]
    modern = SSHServer()
    old = SSHServer(host="127.0.0.2", banner=OPENSSH_96, kex=list(CLASSIC_KEX))
    with running(modern, old):
        result = scan([f"ssh://{modern.endpoint}", f"ssh://{old.endpoint}"])
    assert result.negotiated(modern.endpoint) == "mlkem768x25519-sha256"
    assert "SPK-SSH-KEX-001" not in result.rules(modern.endpoint)
    assert result.negotiated(old.endpoint) == "curve25519-sha256"
    assert {"SPK-SSH-KEX-001", "SPK-LIB-OPENSSH-001"} <= result.rules(old.endpoint)


def test_smtp_starttls_is_probed_after_the_upgrade(scan, pki_p384: PKI) -> None:  # type: ignore[no-untyped-def]
    smtp = SMTPServer(context=tls_context(pki_p384))
    plain = SMTPServer(host="127.0.0.2", context=tls_context(pki_p384), offer_starttls=False)
    with running(smtp, plain):
        result = scan([f"smtp://{smtp.endpoint}", f"smtp://{plain.endpoint}"])
    assert result.negotiated(smtp.endpoint) == ("X25519MLKEM768" if SERVER_HAS_MLKEM else "x25519")
    assert result.coverage(plain.endpoint) == "no-starttls"


def test_out_of_scope_targets_are_refused_and_never_contacted(scan, pki_p384: PKI) -> None:  # type: ignore[no-untyped-def]
    allowed = TLSServer(context=tls_context(pki_p384))
    forbidden = TLSServer(host="127.0.0.2", context=tls_context(pki_p384))
    with running(allowed, forbidden):
        result = scan([f"tls://{allowed.endpoint}"], extra_targets=[f"tls://{forbidden.endpoint}"])
        time.sleep(0.3)
    assert result.outcome.refused and result.outcome.refused[0][0] == forbidden.endpoint
    assert forbidden.connections == 0
    assert allowed.connections > 0
    actions = [e.action for e in AuditLog(result.store).events()]
    assert "scope.refused" in actions and AuditLog(result.store).verify()[0]


def test_no_egress_beyond_approved_endpoints(
    monkeypatch: pytest.MonkeyPatch, pki_p384: PKI
) -> None:
    """Record every socket the scanner opens: each must be an approved ip:port."""
    opened: list[tuple[str, int]] = []
    real = asyncio.open_connection

    async def recording(host: str, port: int, **kwargs):  # type: ignore[no-untyped-def]
        opened.append((host, port))
        return await real(host, port, **kwargs)

    monkeypatch.setattr(net.asyncio, "open_connection", recording)
    server = TLSServer(context=tls_context(pki_p384))
    ssh = SSHServer(host="127.0.0.2")
    with running(server, ssh):
        scope = default_scope(
            "e",
            "Lab",
            "LAB-2",
            endpoints=[f"tls://{server.endpoint}", f"ssh://{ssh.endpoint}"],
            today=AS_OF,
        )
        guard = ScopeGuard(scope, today=AS_OF)
        endpoints, refused = authorize_all(guard, guard.planned_targets(), None)
        ctx = CollectorContext(run_id="r", guard=guard, rate_limiter=RateLimiter(FAST))
        asyncio.run(collect(endpoints, ctx, builtin_collectors()))
    assert not refused and opened
    approved = {(e.ip, e.port) for e in endpoints}
    assert set(opened) <= approved


def test_default_rate_limit_is_enforced_during_a_scan(pki_p384: PKI) -> None:
    servers = [TLSServer(host=f"127.0.0.{i}", context=tls_context(pki_p384)) for i in range(2, 5)]
    with running(*servers):
        scope = default_scope(
            "r", "Lab", "LAB-3", endpoints=[f"tls://{s.endpoint}" for s in servers], today=AS_OF
        )
        guard = ScopeGuard(scope, today=AS_OF)
        endpoints, _ = authorize_all(guard, guard.planned_targets(), None)
        limiter = RateLimiter(RateLimits())
        ctx = CollectorContext(run_id="r", guard=guard, rate_limiter=limiter)
        asyncio.run(collect(endpoints, ctx, builtin_collectors()))
    times = sorted(t for t, _ in limiter.log)
    assert len(times) >= 10
    for i, start in enumerate(times):
        assert sum(1 for t in times[i:] if t - start < 1.0) <= 11  # 10/s plus a burst of one
    per_host: dict[str, list[float]] = {}
    for t, host in limiter.log:
        per_host.setdefault(host, []).append(t)
    assert set(per_host) == {s.host for s in servers}


@pytest.mark.slow
def test_fifty_endpoints_in_under_sixty_seconds(scan, pki_p384: PKI) -> None:  # type: ignore[no-untyped-def]
    servers = [TLSServer(host=f"127.0.1.{i}", context=tls_context(pki_p384)) for i in range(1, 51)]
    with running(*servers):
        start = time.monotonic()
        result = scan([f"tls://{s.endpoint}" for s in servers], limits=RateLimits())
        elapsed = time.monotonic() - start
    ok = [c for c in result.outcome.coverage if c.status == "ok"]
    assert len(ok) == 50
    assert elapsed < 60, f"50 endpoints took {elapsed:.1f}s"


# --- regressions -------------------------------------------------------------------------
class TricklingSSHServer(_Server):
    """Sends a pre-banner line every 0.15 s, always just inside the read timeout."""

    def _serve(self, conn: socket.socket) -> None:
        conn.settimeout(5)
        with conn:
            for _ in range(60):
                try:
                    conn.sendall(b"please wait\r\n")
                except OSError:
                    return
                time.sleep(0.15)


def test_trickling_ssh_server_cannot_hold_the_probe(scan) -> None:  # type: ignore[no-untyped-def]
    server = TricklingSSHServer()
    limits = RateLimits(rate=200, per_host=1, timeout=0.3, jitter=0)
    with running(server):
        start = time.monotonic()
        result = scan([f"ssh://{server.endpoint}"], limits=limits)
        elapsed = time.monotonic() - start
    assert result.coverage(server.endpoint) == "timeout"
    assert elapsed < 3, f"the probe was held for {elapsed:.1f}s"


def test_one_failing_endpoint_does_not_abort_the_scan(
    scan, pki_p384: PKI, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    broken = TLSServer(context=tls_context(pki_p384))
    healthy = TLSServer(host="127.0.0.2", context=tls_context(pki_p384))
    real_probe = TLSCollector.probe

    async def probe(self, ep, ctx):  # type: ignore[no-untyped-def]
        if ep.location == broken.endpoint:
            raise RuntimeError("unexpected")
        return await real_probe(self, ep, ctx)

    monkeypatch.setattr(TLSCollector, "probe", probe)
    with running(broken, healthy):
        result = scan([f"tls://{broken.endpoint}", f"tls://{healthy.endpoint}"])
    assert result.coverage(broken.endpoint) == "error"
    assert result.coverage(healthy.endpoint) == "ok"
    assert result.negotiated(healthy.endpoint)


def test_unreadable_chain_keeps_the_other_tls_results(
    scan, pki_p384: PKI, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    """A malformed certificate used to raise ValueError and abort the whole scan."""

    def broken_chain(ders, host, use_trust_store=True):  # type: ignore[no-untyped-def]
        raise ParseError("cannot parse certificate #0: bad SAN")

    monkeypatch.setattr(x509info, "describe_chain", broken_chain)
    server = TLSServer(context=tls_context(pki_p384))
    with running(server):
        result = scan([f"tls://{server.endpoint}"])
    assert result.coverage(server.endpoint) == "ok"
    assert result.negotiated(server.endpoint)
    detail = next(c.detail for c in result.outcome.coverage if c.location == server.endpoint)
    assert "certificate chain unreadable" in detail
