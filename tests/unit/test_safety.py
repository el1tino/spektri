"""Safety properties: rate limits, audit chain, storage permissions, no stray sockets."""

from __future__ import annotations

import ast
import asyncio
import stat
import time
from pathlib import Path

import pytest

import spektri
from conftest import AS_OF
from spektri.collectors.base import DATA_CLASS_ALLOWLIST, builtin_collectors, load_collectors
from spektri.core.audit import AuditLog
from spektri.core.config import Settings, load_settings, save_settings
from spektri.core.errors import SpektriError
from spektri.core.models import RiskAcceptance, ScanRun
from spektri.core.ratelimit import RateLimiter, RateLimits
from spektri.core.store import Store

SRC = Path(spektri.__file__).parent


# --- rate limiting -----------------------------------------------------------------------
def test_limits_above_defaults_need_explicit_acceptance() -> None:
    RateLimits().check(accept_load=False)
    with pytest.raises(SpektriError, match="i-accept-load"):
        RateLimits(rate=50).check(accept_load=False)
    with pytest.raises(SpektriError):
        RateLimits(per_host=4).check(accept_load=False)
    RateLimits(rate=50, per_host=4).check(accept_load=True)


def test_rate_limit_caps_new_connections_per_second() -> None:
    limiter = RateLimiter(RateLimits(rate=10, jitter=0))

    async def burst() -> None:
        async def one(i: int) -> None:
            async with limiter.slot(f"10.0.0.{i}"):
                pass

        await asyncio.gather(*(one(i) for i in range(11)))

    start = time.monotonic()
    asyncio.run(burst())
    elapsed = time.monotonic() - start
    assert limiter.connections == 11
    assert elapsed >= 0.95, f"11 connections at 10/s took only {elapsed:.2f}s"
    times = sorted(t for t, _ in limiter.log)
    # No one-second window holds more than rate + burst connections.
    for i, t in enumerate(times):
        assert sum(1 for u in times[i:] if u - t < 1.0) <= 11


def test_one_connection_per_host_at_a_time() -> None:
    limiter = RateLimiter(RateLimits(rate=1000, per_host=1, jitter=0))
    active = 0
    peak = 0

    async def run() -> None:
        async def one() -> None:
            nonlocal active, peak
            async with limiter.slot("10.0.0.1"):
                active += 1
                peak = max(peak, active)
                await asyncio.sleep(0.01)
                active -= 1

        await asyncio.gather(*(one() for _ in range(5)))

    asyncio.run(run())
    assert peak == 1


# --- audit log ---------------------------------------------------------------------------
def test_audit_chain_detects_tampering(tmp_path: Path) -> None:
    with Store(tmp_path / "s.db") as store:
        log = AuditLog(store, "tester")
        log.record("scan.start", "run-1", targets=3)
        log.record("scope.refused", "1.2.3.4:443", reason="not in scope")
        log.record("scan.finish", "run-1", findings=2)
        assert log.verify() == (True, "audit chain intact")
        store.conn.execute("UPDATE audit SET details = '{\"targets\": 1}' WHERE seq = 1")
        ok, message = log.verify()
        assert not ok and "entry 1" in message


def test_audit_chain_detects_deleted_entries(tmp_path: Path) -> None:
    with Store(tmp_path / "s.db") as store:
        log = AuditLog(store, "tester")
        for i in range(3):
            log.record("event", str(i))
        store.conn.execute("DELETE FROM audit WHERE seq = 2")
        assert not log.verify()[0]


# --- storage -----------------------------------------------------------------------------
def test_database_is_private_and_retention_applies(tmp_path: Path) -> None:
    path = tmp_path / "data" / "spektri.db"
    with Store(path) as store:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        for _ in range(5):
            run = ScanRun(
                tool_version="t",
                policy_version="p",
                policy_sha256="x",
                scope_sha256="y",
                profiles=[],
                operator="o",
                collectors=[],
                as_of=AS_OF,
            )
            store.create_run(run)
            store.finish_run(run.id, "complete")
            time.sleep(0.002)
        assert store.apply_retention(keep=2) == 3
        assert len(store.list_runs()) == 2


def test_risk_acceptances_persist(tmp_path: Path) -> None:
    with Store(tmp_path / "s.db") as store:
        import datetime as dt

        store.accept(
            "abc",
            RiskAcceptance(owner="CISO", reason="vendor fix in Q2", until=dt.date(2027, 6, 30)),
        )
        assert store.acceptances()["abc"].owner == "CISO"


def test_telemetry_cannot_be_enabled(tmp_path: Path) -> None:
    assert Settings().telemetry is False
    path = tmp_path / "config.yaml"
    save_settings(Settings(), path)
    path.write_text(path.read_text().replace("telemetry: false", "telemetry: true"))
    with pytest.raises(SpektriError, match="telemetry"):
        load_settings(path)


# --- architecture ------------------------------------------------------------------------
CONNECT_CALLS = {
    ("asyncio", "open_connection"),
    ("socket", "create_connection"),
    ("socket", "socket"),
    ("asyncio", "start_server"),
}
# core/net.py opens every probe connection; core/dnstxt.py only talks to the system
# resolver to check the scope's DNS TXT proof.
ALLOWED_SOCKET_MODULES = {"core/net.py", "core/dnstxt.py"}


def test_only_the_guarded_module_opens_connections() -> None:
    offenders = []
    for path in SRC.rglob("*.py"):
        rel = path.relative_to(SRC).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and (node.value.id, node.attr) in CONNECT_CALLS
                and rel not in ALLOWED_SOCKET_MODULES
            ):
                offenders.append(f"{rel}:{node.lineno} {node.value.id}.{node.attr}")
            if isinstance(node, ast.ImportFrom) and node.module in ("socket", "asyncio"):
                names = {a.name for a in node.names}
                if (
                    names & {"open_connection", "create_connection", "socket"}
                    and rel not in ALLOWED_SOCKET_MODULES
                ):
                    offenders.append(f"{rel}:{node.lineno} from {node.module} import {names}")
    assert not offenders, offenders


def test_no_module_reads_private_keys() -> None:
    forbidden = ("load_pem_private_key", "load_der_private_key", "load_ssh_private_key")
    allowed = {
        "policy/sign.py",  # the maintainer's policy signing tool, never used in a scan
        # Spektri's own scope-signing key from its data directory, used by `init`, `scope
        # sign/renew` and `new-client`: never a scanned server's key, never read in a scan.
        "core/scope_signing.py",
    }
    hits = [
        p.relative_to(SRC).as_posix()
        for p in SRC.rglob("*.py")
        if any(f in p.read_text(encoding="utf-8") for f in forbidden)
        and p.relative_to(SRC).as_posix() not in allowed
    ]
    assert not hits


def test_scans_never_import_the_scope_signing_key() -> None:
    scan_code = [SRC / "runner.py", SRC / "core" / "scope.py", *(SRC / "collectors").rglob("*.py")]
    hits = [
        p.relative_to(SRC).as_posix()
        for p in scan_code
        if "scope_signing" in p.read_text(encoding="utf-8")
    ]
    assert not hits


def test_collectors_declare_only_allowlisted_data_classes() -> None:
    collectors = builtin_collectors()
    assert set(collectors) == {"tls", "ssh"}
    for cls in collectors.values():
        assert cls().data_classes_touched() <= DATA_CLASS_ALLOWLIST


def test_third_party_collectors_are_off_by_default() -> None:
    assert set(load_collectors(allow_third_party=False)) == {"tls", "ssh"}


@pytest.mark.parametrize(
    "limits",
    [
        RateLimits(rate=float("nan")),
        RateLimits(rate=float("inf")),
        RateLimits(timeout=float("nan")),
        RateLimits(timeout=float("inf")),
        RateLimits(jitter=float("nan")),
    ],
)
def test_non_finite_rate_limits_are_refused_even_with_accept_load(limits: RateLimits) -> None:
    """NaN compares false with everything: `--rate nan` used to switch rate limiting off
    without --i-accept-load."""
    for accept_load in (False, True):
        with pytest.raises(SpektriError, match="finite"):
            limits.check(accept_load)
