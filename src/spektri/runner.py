"""Scan orchestration: scope -> collectors -> normaliser -> asset context -> risk -> store.

Each run stores the policy hash and the scope hash so its results can be reproduced.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from spektri import __version__
from spektri.collectors.base import Collector, CollectorContext, load_collectors
from spektri.core.assets import AssetResolver, load_assets
from spektri.core.audit import AuditLog, operator_name
from spektri.core.errors import ScopeViolation
from spektri.core.models import Asset, CoverageRecord, Finding, Observation, ScanRun
from spektri.core.ratelimit import RateLimiter, RateLimits
from spektri.core.scope import AuthorizedEndpoint, EndpointSpec, ScopeGuard, host_port
from spektri.core.store import DEFAULT_KEEP_RUNS, Store
from spektri.policy.effective import EffectivePolicy
from spektri.policy.loader import LoadedPolicy
from spektri.risk.engine import EngineResult, Readiness, RiskEngine


@dataclass
class ScanOptions:
    limits: RateLimits = field(default_factory=RateLimits)
    accept_load: bool = False
    deep: bool = False
    profiles: list[str] = field(default_factory=list)
    assets_path: Path | None = None
    allow_third_party: bool = False
    keep_runs: int = DEFAULT_KEEP_RUNS
    as_of: date | None = None


@dataclass
class ScanOutcome:
    run: ScanRun
    findings: list[Finding]
    assets: dict[str, Asset]
    coverage: list[CoverageRecord]
    refused: list[tuple[str, str]]
    readiness: Readiness
    asset_scores: dict[str, int]
    unmatched: list[str]
    connections: int

    @property
    def counts(self) -> dict[str, int]:
        counts = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
        for finding in self.findings:
            if finding.status.value == "open":
                counts[finding.priority.value] += 1
        return counts


def authorize_all(
    guard: ScopeGuard, specs: Sequence[EndpointSpec], audit: AuditLog | None
) -> tuple[list[AuthorizedEndpoint], list[tuple[str, str]]]:
    """Ask the Scope Guard about every target. Refusals are logged and never probed."""
    approved: list[AuthorizedEndpoint] = []
    refused: list[tuple[str, str]] = []
    for spec in specs:
        target = host_port(spec.host, spec.port)
        try:
            approved.append(guard.authorize(spec.host, spec.port, spec.protocol))
        except ScopeViolation as exc:
            reason = str(exc).split(": ", 1)[-1]
            refused.append((target, reason))
            if audit:
                audit.record("scope.refused", target, reason=reason)
    return approved, refused


async def collect(
    endpoints: Sequence[AuthorizedEndpoint],
    ctx: CollectorContext,
    collectors: dict[str, type[Collector]],
) -> list[Observation]:
    observations: list[Observation] = []
    for cls in collectors.values():
        collector = cls()
        targets = collector.validate_targets(endpoints, ctx.guard)
        if not targets:
            continue
        async for observation in collector.collect(targets, ctx):
            observations.append(observation)
    return observations


def summary_dict(
    outcome_readiness: Readiness,
    counts: dict[str, int],
    asset_scores: dict[str, int],
    unmatched: list[str],
    connections: int,
    refused: int,
    warnings: list[str],
) -> dict[str, Any]:
    return {
        "readiness": {
            "percent": outcome_readiness.percent,
            "usages": outcome_readiness.usages,
            "ready_usages": outcome_readiness.ready_usages,
            "unclassified": outcome_readiness.unclassified,
            "by_role": {k: list(v) for k, v in outcome_readiness.by_role.items()},
        },
        "counts": counts,
        "asset_scores": asset_scores,
        "unmatched": unmatched,
        "connections": connections,
        "refused": refused,
        "policy_warnings": warnings,
    }


def run_network_scan(
    store: Store,
    guard: ScopeGuard,
    specs: Sequence[EndpointSpec],
    policy: LoadedPolicy,
    effective: EffectivePolicy,
    options: ScanOptions,
    audit: AuditLog,
) -> ScanOutcome:
    options.limits.check(options.accept_load)
    as_of = options.as_of or datetime.now(UTC).date()
    collectors = load_collectors(options.allow_third_party)
    run = ScanRun(
        tool_version=__version__,
        policy_version=policy.version,
        policy_sha256=policy.sha256,
        scope_sha256=guard.scope_sha256,
        profiles=effective.profile_ids,
        operator=operator_name(),
        collectors=sorted(collectors),
        as_of=as_of,
    )
    store.create_run(run, guard.scope.canonical_json().decode())
    audit.record(
        "scan.start",
        run.id,
        scope_sha256=guard.scope_sha256,
        policy_version=policy.version,
        policy_sha256=policy.sha256,
        profiles=effective.profile_ids,
        targets=len(specs),
        limits=options.limits.__dict__,
        deep=options.deep,
    )

    endpoints, refused = authorize_all(guard, specs, audit)
    limiter = RateLimiter(options.limits)
    ctx = CollectorContext(
        run_id=run.id,
        guard=guard,
        rate_limiter=limiter,
        audit=audit,
        tool_version=__version__,
        deep=options.deep,
    )
    ctx.coverage.extend(
        CoverageRecord(collector="scope-guard", location=t, status="refused", detail=r)
        for t, r in refused
    )
    status = "complete"
    try:
        observations = asyncio.run(collect(endpoints, ctx, collectors)) if endpoints else []
    except KeyboardInterrupt:
        status = "cancelled"
        observations = []
    audit.record(
        "probe.batch",
        run.id,
        endpoints=len(endpoints),
        connections=limiter.connections,
        observations=len(observations),
    )

    resolver = AssetResolver(load_assets(options.assets_path))
    by_location = {e.location: e for e in endpoints}
    assets: dict[str, Asset] = {}
    for obs in observations:
        ep = by_location.get(obs.location)
        asset = resolver.resolve(
            obs.host, ep.ip if ep else "", obs.port, ep.exposure_hint if ep else "internal"
        )
        assets[asset.id] = asset
        obs.asset_id = asset.id
        alg = effective.normalise(obs.raw_name, obs.params)
        obs.algorithm_id = alg.id if alg else None

    engine = RiskEngine(effective, as_of)
    result: EngineResult = engine.run(observations, assets, store.acceptances())
    for finding in result.findings:
        earlier = store.first_seen(finding.key)
        if earlier and earlier < finding.first_seen:
            finding.first_seen = earlier

    counts = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    for finding in result.findings:
        if finding.status.value == "open":
            counts[finding.priority.value] += 1
    store.save_assets(run.id, assets.values())
    store.save_observations(observations)
    store.save_findings(result.findings)
    store.save_coverage(run.id, ctx.coverage)
    store.set_run_summary(
        run.id,
        summary_dict(
            result.readiness,
            counts,
            result.asset_scores,
            result.unmatched_names,
            limiter.connections,
            len(refused),
            policy.warnings,
        ),
    )
    store.finish_run(run.id, status)
    run = store.get_run(run.id) or run
    audit.record("scan.finish", run.id, status=status, findings=len(result.findings), **counts)
    removed = store.apply_retention(options.keep_runs)
    if removed:
        audit.record("retention", "runs", removed=removed, keep=options.keep_runs)
    return ScanOutcome(
        run,
        result.findings,
        assets,
        ctx.coverage,
        refused,
        result.readiness,
        result.asset_scores,
        result.unmatched_names,
        limiter.connections,
    )
