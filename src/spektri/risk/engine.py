"""The risk engine: a pure, deterministic function (spec 4.1, 5.3).

    (observations, asset context, policy, date) -> findings

It reads nothing from disk or the network, so the same inputs always give the same
findings, and a policy change alone can change the results.
"""

from __future__ import annotations

import operator
import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

from spektri.core.ids import stable_key
from spektri.core.models import (
    Asset,
    Factors,
    Finding,
    FindingStatus,
    Observation,
    Priority,
    RiskAcceptance,
    Role,
    Upgradability,
)
from spektri.policy.effective import EffectivePolicy
from spektri.policy.model import Algorithm, Deadline, ParamCondition, Rule, Status
from spektri.risk import mosca

ROLE_USE = {
    Role.KEY_EXCHANGE: "key-establishment",
    Role.CERTIFICATE: "signature",
    Role.SIGNATURE: "signature",
    Role.CIPHER: "symmetric",
    Role.HASH: "hash",
    Role.PROTOCOL: "protocol",
    Role.LIBRARY: "key-establishment",
}
READY_STATUSES = ("approved", "approved-hybrid")
_NUM = re.compile(r"\d+")


def version_key(text: str) -> tuple[int, ...]:
    return tuple(int(n) for n in _NUM.findall(str(text))[:4])


def _param_ok(value: Any, condition: Any) -> bool:
    if not isinstance(condition, dict):
        return bool(value == condition)
    cond = ParamCondition.model_validate(condition)
    checks: list[bool] = []
    if "eq" in condition:
        checks.append(value == cond.eq)
    if "ne" in condition:
        checks.append(value != cond.ne)
    if cond.in_ is not None:
        checks.append(value in cond.in_)
    numeric = isinstance(value, (int, float)) and not isinstance(value, bool)
    comparisons: tuple[tuple[float | None, Callable[[Any, Any], bool]], ...] = (
        (cond.lt, operator.lt),
        (cond.le, operator.le),
        (cond.gt, operator.gt),
        (cond.ge, operator.ge),
    )
    for bound, test in comparisons:
        if bound is not None:
            checks.append(numeric and test(value, bound))
    if cond.version_lt is not None:
        checks.append(value is not None and version_key(value) < version_key(cond.version_lt))
    if cond.version_ge is not None:
        checks.append(value is not None and version_key(value) >= version_key(cond.version_ge))
    return all(checks) if checks else True


def rule_matches(
    rule: Rule, obs: Observation, alg: Algorithm | None, status: Status | None
) -> bool:
    m = rule.match
    if m.protocols is not None and obs.protocol not in m.protocols:
        return False
    if m.roles is not None and obs.role.value not in m.roles:
        return False
    if m.raw_names is not None and obs.raw_name.lower() not in {n.lower() for n in m.raw_names}:
        return False
    if m.algorithm_ids is not None and (alg is None or alg.id not in m.algorithm_ids):
        return False
    if m.algorithm_status is not None and (status is None or status not in m.algorithm_status):
        return False
    if m.quantum_vulnerable is not None and (
        alg is None or alg.quantum_vulnerable != m.quantum_vulnerable
    ):
        return False
    return all(_param_ok(obs.params.get(k), c) for k, c in m.params.items())


@dataclass
class Readiness:
    percent: float
    ready_weight: float
    total_weight: float
    usages: int
    ready_usages: int
    unclassified: int
    by_role: dict[str, tuple[int, int]] = field(default_factory=dict)  # role -> (ready, total)


@dataclass
class EngineResult:
    findings: list[Finding]
    asset_scores: dict[str, int]
    readiness: Readiness
    unmatched_names: list[str]


@dataclass
class RiskEngine:
    policy: EffectivePolicy
    as_of: date

    # -- factors ----------------------------------------------------------------------
    def vulnerability(
        self, rule: Rule, alg: Algorithm | None, status: Status | None, use: str
    ) -> tuple[float, str]:
        value, label = 0.0, "approved"
        if rule.vulnerability is not None:
            value, label = rule.vulnerability, f"set by rule {rule.id}"
        else:
            for vclass in self.policy.bundle.risk.vulnerability:
                when = vclass.when
                if when.status is not None and (status is None or status not in when.status):
                    continue
                if when.quantum_vulnerable is not None and (
                    alg is None or alg.quantum_vulnerable != when.quantum_vulnerable
                ):
                    continue
                if when.advisory is not None and (
                    alg is None or bool(alg.advisories) != when.advisory
                ):
                    continue
                if when.use is not None and use not in when.use:
                    continue
                value, label = vclass.value, vclass.label
                break
        floor = self.policy.qv_vulnerability_floor
        if floor is not None and alg is not None and alg.quantum_vulnerable and value < floor:
            value, label = floor, "precautionary profile floor"
        return value, label

    def deadlines(
        self, rule: Rule, alg: Algorithm | None, status: Status | None, use: str, obs: Observation
    ) -> list[Deadline]:
        named = list(rule.deadlines) + (list(alg.deadlines) if alg else [])
        found: dict[str, Deadline] = {}
        for deadline_id in named:
            deadline = self.policy.deadline(deadline_id)
            if self.policy.profile_applies(deadline):
                found[deadline.id] = deadline
        for deadline in self.policy.bundle.deadlines:
            sel = deadline.selectors
            if sel is None or deadline.id in found or not self.policy.profile_applies(deadline):
                continue
            if sel.algorithm_ids is not None and (alg is None or alg.id not in sel.algorithm_ids):
                continue
            if sel.quantum_vulnerable is not None and (
                alg is None or alg.quantum_vulnerable != sel.quantum_vulnerable
            ):
                continue
            if sel.status is not None and (status is None or status not in sel.status):
                continue
            if sel.use is not None and use not in sel.use:
                continue
            if sel.roles is not None and obs.role.value not in sel.roles:
                continue
            found[deadline.id] = deadline
        return sorted(found.values(), key=lambda d: (d.date, not d.hard, d.id))

    def trust_lifetime(self, obs: Observation) -> float:
        not_after = obs.params.get("not_after")
        if isinstance(not_after, str):
            try:
                return mosca.years_until(date.fromisoformat(not_after), self.as_of)
            except ValueError:
                pass
        return self.policy.bundle.risk.default_trust_lifetime_years

    # -- evaluation -------------------------------------------------------------------
    def evaluate_observation(self, obs: Observation, asset: Asset) -> list[Finding]:
        alg = self.policy.normalise(obs.raw_name, obs.params)
        status = self.policy.status(alg.id) if alg else None
        matched = [r for r in self.policy.rules if rule_matches(r, obs, alg, status)]
        matched_ids = {r.id for r in matched}
        findings = []
        for rule in matched:
            if any(s in matched_ids for s in rule.suppressed_by):
                continue
            findings.append(self._finding(rule, obs, asset, alg, status))
        return findings

    def _finding(
        self,
        rule: Rule,
        obs: Observation,
        asset: Asset,
        alg: Algorithm | None,
        status: Status | None,
    ) -> Finding:
        risk = self.policy.bundle.risk
        use = rule.use or ROLE_USE[obs.role]
        upgradability = (
            Upgradability(rule.upgradability) if rule.upgradability else asset.upgradability
        )
        v, _v_label = self.vulnerability(rule, alg, status, use)
        x = self.trust_lifetime(obs) if use == "signature" else asset.data_shelf_life_years
        y = risk.migration_years[upgradability.value]
        z = mosca.threat_horizon(self.policy.planning_threat_year, self.as_of)
        m = mosca.mosca(x, y, z)
        e = risk.exposure[asset.exposure.value]
        u = risk.upgrade_difficulty[upgradability.value]
        deadlines = self.deadlines(rule, alg, status, use, obs)
        deadline = deadlines[0] if deadlines else None
        days_left = (deadline.date - self.as_of).days if deadline else None
        d = mosca.deadline_factor(days_left, risk.deadline_buckets, risk.deadline_default)
        c = 1.0 if asset.dora_cif else risk.criticality[asset.criticality.value]
        score = mosca.score(v, m, e, u, d, c, risk.weights)

        bands = risk.priority_bands
        hard = bool(
            deadline
            and deadline.hard
            and days_left is not None
            and days_left <= bands.hard_deadline_days
        )
        if score >= bands.P1 or hard:
            priority = Priority.P1
        elif score >= bands.P2:
            priority = Priority.P2
        elif score >= bands.P3:
            priority = Priority.P3
        else:
            priority = Priority.P4

        discriminator = str(obs.params.get("fingerprint_sha256", ""))
        key = stable_key(
            rule.id, obs.location, alg.id if alg else obs.raw_name.lower(), discriminator
        )
        observed = obs.raw_name
        if (
            obs.params.get("key_bits")
            and obs.role is Role.CERTIFICATE
            and not obs.params.get("curve")
        ):
            observed = f"{obs.raw_name}-{obs.params['key_bits']}"
        return Finding(
            id=stable_key("finding", obs.run_id, key),
            key=key,
            run_id=obs.run_id,
            observation_id=obs.id,
            asset_id=asset.id,
            location=obs.location,
            rule_id=rule.id,
            title=rule.title,
            algorithm_id=alg.id if alg else None,
            observed_value=observed,
            score=score,
            priority=priority,
            factors=Factors(V=v, M=round(m, 4), E=e, U=u, D=d, C=c, x=round(x, 2), y=y, z=z),
            deadline=deadline.date if deadline else None,
            deadline_id=deadline.id if deadline else None,
            deadline_source=deadline.source if deadline else None,
            deadline_hard=bool(deadline and deadline.hard),
            remediation_id=rule.remediation,
            regulatory_refs=list(self.policy.bundle.mappings.rules.get(rule.id, [])),
            use=use,
            upgradability=upgradability,
            first_seen=obs.observed_at,
            last_seen=obs.observed_at,
            evidence=obs.evidence,
        )

    def assign_wave(self, finding: Finding) -> int | None:
        for wave in self.policy.bundle.waves:
            m = wave.match
            if m.rules is not None and finding.rule_id not in m.rules:
                continue
            if m.uses is not None and finding.use not in m.uses:
                continue
            if m.upgradability is not None and finding.upgradability.value not in m.upgradability:
                continue
            return wave.wave
        return None

    def run(
        self,
        observations: list[Observation],
        assets: dict[str, Asset],
        acceptances: dict[str, RiskAcceptance] | None = None,
    ) -> EngineResult:
        acceptances = acceptances or {}
        by_key: dict[str, Finding] = {}
        unmatched: set[str] = set()
        for obs in observations:
            asset = assets[obs.asset_id or ""]
            for finding in self.evaluate_observation(obs, asset):
                earlier = by_key.get(finding.key)
                if earlier is not None:
                    # Several observations of one algorithm at one place (for example two
                    # RSA signature names on one SSH host key) make one finding.
                    names = dict.fromkeys(
                        [*earlier.observed_value.split(", "), finding.observed_value]
                    )
                    keep = finding if finding.score > earlier.score else earlier
                    keep.observed_value = ", ".join(names)
                    by_key[finding.key] = keep
                    continue
                finding.wave = self.assign_wave(finding)
                acceptance = acceptances.get(finding.key)
                local = self.policy.acceptance_for(finding.key, self.as_of)
                if local and not acceptance:
                    acceptance = RiskAcceptance(
                        owner=local[0],
                        reason=local[1],
                        until=local[2],
                        recorded_at=datetime.now(UTC),
                    )
                if acceptance and acceptance.until >= self.as_of:
                    finding.status = FindingStatus.ACCEPTED
                    finding.risk_acceptance = acceptance
                by_key[finding.key] = finding
            if (
                obs.role is not Role.LIBRARY
                and self.policy.normalise(obs.raw_name, obs.params) is None
            ):
                unmatched.add(f"{obs.protocol}/{obs.role.value}: {obs.raw_name}")
        findings = sorted(
            by_key.values(),
            key=lambda f: (-f.score, f.priority.value, f.rule_id, f.location, f.key),
        )
        return EngineResult(
            findings,
            self.asset_scores(findings, assets),
            self.readiness(observations, assets),
            sorted(unmatched),
        )

    def asset_scores(self, findings: list[Finding], assets: dict[str, Asset]) -> dict[str, int]:
        by_asset: dict[str, list[Finding]] = defaultdict(list)
        for finding in findings:
            if finding.status is FindingStatus.OPEN:
                by_asset[finding.asset_id].append(finding)
        bonus = self.policy.bundle.risk.asset_score_bonus
        return {
            asset_id: mosca.asset_score(
                [f.score for f in by_asset.get(asset_id, [])],
                sum(
                    1
                    for f in by_asset.get(asset_id, [])
                    if f.priority in (Priority.P1, Priority.P2)
                ),
                bonus,
            )
            for asset_id in assets
        }

    def readiness(self, observations: list[Observation], assets: dict[str, Asset]) -> Readiness:
        """Criticality-weighted share of crypto usages that are approved or approved-hybrid."""
        risk = self.policy.bundle.risk
        ready_w = total_w = 0.0
        usages = ready = unclassified = 0
        by_role: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        for obs in observations:
            if not obs.params.get("primary") or obs.role is Role.LIBRARY:
                continue
            alg = self.policy.normalise(obs.raw_name, obs.params)
            if alg is None:
                unclassified += 1
                continue
            asset = assets[obs.asset_id or ""]
            weight = 1.0 if asset.dora_cif else risk.criticality[asset.criticality.value]
            ok = self.policy.status(alg.id) in READY_STATUSES
            usages += 1
            total_w += weight
            by_role[obs.role.value][1] += 1
            if ok:
                ready += 1
                ready_w += weight
                by_role[obs.role.value][0] += 1
        percent = round(100.0 * ready_w / total_w, 1) if total_w else 0.0
        return Readiness(
            percent,
            ready_w,
            total_w,
            usages,
            ready,
            unclassified,
            {k: (v[0], v[1]) for k, v in sorted(by_role.items())},
        )
