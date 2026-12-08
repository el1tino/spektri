"""The effective policy: bundle + selected profiles + local overrides, and the normaliser.

The normaliser maps raw names (IANA, OpenSSL, SSH, JCA names, OIDs, TLS code points)
to canonical algorithm IDs using the policy's aliases (spec 4.1).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Any

from spektri.core.errors import PolicyError
from spektri.policy.model import (
    STATUS_RANK,
    Algorithm,
    Deadline,
    LocalOverrides,
    PolicyBundle,
    Profile,
    Rule,
    Status,
)


@dataclass
class EffectivePolicy:
    bundle: PolicyBundle
    profile_ids: list[str] = field(default_factory=list)
    local: LocalOverrides | None = None

    def __post_init__(self) -> None:
        known = {p.id: p for p in self.bundle.profiles}
        default = next(p.id for p in self.bundle.profiles if p.default)
        ids = [default] + [p for p in self.profile_ids if p != default]
        unknown = [p for p in ids if p not in known]
        if unknown:
            raise PolicyError(
                f"unknown profile(s) {', '.join(unknown)}; available: {', '.join(known)}"
            )
        self.profile_ids = ids
        self.profiles: list[Profile] = [known[p] for p in ids]
        self._algorithms = {a.id: a for a in self.bundle.algorithms}
        self._status = self._compute_status()
        self._rules = {r.id: r for r in self.bundle.rules}
        self._deadlines = {d.id: d for d in self.bundle.deadlines}
        self._alias_index: dict[str, list[Algorithm]] = {}
        self._patterned: list[Algorithm] = []
        for alg in self.bundle.algorithms:
            for alias in alg.aliases:
                self._alias_index.setdefault(alias.lower(), []).append(alg)
            if alg.alias_patterns:
                self._patterned.append(alg)

    # -- status with overlays --------------------------------------------------------
    def _compute_status(self) -> dict[str, Status]:
        status: dict[str, Status] = {a.id: a.status for a in self.bundle.algorithms}
        for profile in self.profiles:
            for alg_id, new in profile.status_overrides.items():
                if STATUS_RANK[new] > STATUS_RANK[status[alg_id]]:
                    status[alg_id] = new
        if self.local:
            for alg_id, new in self.local.status_overrides.items():
                if alg_id not in status:
                    raise PolicyError(f"policy.local.yaml: unknown algorithm {alg_id}")
                if STATUS_RANK[new] < STATUS_RANK[status[alg_id]]:
                    raise PolicyError(
                        f"policy.local.yaml may only make rules stricter: cannot move "
                        f"{alg_id} from {status[alg_id]} to {new}"
                    )
                status[alg_id] = new
        return status

    def status(self, algorithm_id: str) -> Status:
        return self._status[algorithm_id]

    def algorithm(self, algorithm_id: str) -> Algorithm:
        return self._algorithms[algorithm_id]

    def rule(self, rule_id: str) -> Rule:
        try:
            return self._rules[rule_id]
        except KeyError:
            raise PolicyError(f"no rule {rule_id} in policy {self.version}") from None

    @property
    def rules(self) -> list[Rule]:
        return self.bundle.rules

    @property
    def version(self) -> str:
        return self.bundle.policy_version

    @property
    def planning_threat_year(self) -> int:
        years = [p.planning_threat_year for p in self.profiles if p.planning_threat_year]
        return min([self.bundle.risk.planning_threat_year, *years])

    @property
    def qv_vulnerability_floor(self) -> float | None:
        floors = [
            p.min_vulnerability_quantum_vulnerable
            for p in self.profiles
            if p.min_vulnerability_quantum_vulnerable is not None
        ]
        return max(floors) if floors else None

    @property
    def precautionary(self) -> bool:
        return any(p.precautionary for p in self.profiles)

    def deadline(self, deadline_id: str) -> Deadline:
        return self._deadlines[deadline_id]

    def profile_applies(self, deadline: Deadline) -> bool:
        return "*" in deadline.profiles or any(p in self.profile_ids for p in deadline.profiles)

    # -- normaliser -------------------------------------------------------------------
    def normalise(self, raw_name: str, params: dict[str, Any] | None = None) -> Algorithm | None:
        """Map a raw name to an algorithm entry. Key size picks between sized entries."""
        lowered = raw_name.lower()
        candidates = list(self._alias_index.get(lowered, []))
        candidates += [
            a for a in self._patterned if a not in candidates and a.matches_name(raw_name)
        ]
        if not candidates:
            return None
        bits = (params or {}).get("key_bits")
        if isinstance(bits, int):
            for alg in candidates:
                if alg.key_size is None or alg.key_size.contains(bits):
                    return alg
            return None
        for alg in candidates:
            if alg.key_size is None:
                return alg
        return candidates[0]

    def acceptance_for(self, finding_key: str, today: date) -> tuple[str, str, date] | None:
        if not self.local:
            return None
        for entry in self.local.risk_acceptances:
            if finding_key.startswith(entry.finding) and entry.until >= today:
                return entry.owner, entry.reason, entry.until
        return None
