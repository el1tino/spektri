"""Policy bundle model (spec 6.1). The bundle, not the code, carries every algorithm judgement."""

from __future__ import annotations

import fnmatch
import re
from datetime import date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Status = Literal[
    "approved", "approved-hybrid", "watch", "transitional", "deprecated", "disallowed", "broken"
]
STATUS_RANK: dict[str, int] = {
    "approved": 0,
    "approved-hybrid": 1,
    "watch": 2,
    "transitional": 3,
    "deprecated": 4,
    "disallowed": 5,
    "broken": 6,
}
Use = Literal["key-establishment", "signature", "symmetric", "hash", "protocol"]
UpgradabilityName = Literal["config", "package", "vendor", "firmware", "hardware"]

_VERSION = re.compile(r"^\d{4}\.\d{1,2}\.\d+$")


def version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("."))


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Source(_Strict):
    id: str
    title: str
    url: str | None = None
    published: date | None = None


class KeySize(_Strict):
    min: int | None = None
    max: int | None = None

    def contains(self, bits: int) -> bool:
        return (self.min is None or bits >= self.min) and (self.max is None or bits <= self.max)


class Algorithm(_Strict):
    id: str
    name: str
    family: str
    primitive: str  # kem, key-agree, signature, block-cipher, ae, hash, mac, protocol, ...
    parameter_set: str | None = None
    quantum_vulnerable: bool
    status: Status
    nist_quantum_security_level: int = Field(ge=0, le=5)
    aliases: list[str] = Field(default_factory=list)
    alias_patterns: list[str] = Field(default_factory=list)
    key_size: KeySize | None = None
    hybrid_components: list[str] = Field(default_factory=list)
    oid: str | None = None
    advisories: list[str] = Field(default_factory=list)  # e.g. the AI-disclosure watchlist
    watch: list[str] = Field(default_factory=list)  # lists naming it, e.g. NSA inventory
    deadlines: list[str] = Field(default_factory=list)
    replacement: str | None = None
    rationale: str
    sources: list[str] = Field(default_factory=list)

    def matches_name(self, raw: str) -> bool:
        lowered = raw.lower()
        if lowered in (a.lower() for a in self.aliases):
            return True
        return any(fnmatch.fnmatchcase(lowered, p.lower()) for p in self.alias_patterns)


class DeadlineSelector(_Strict):
    algorithm_ids: list[str] | None = None
    quantum_vulnerable: bool | None = None
    status: list[Status] | None = None
    use: list[Use] | None = None
    roles: list[str] | None = None


class Deadline(_Strict):
    id: str
    date: date
    title: str
    source: str
    hard: bool = False  # a hard deadline within 180 days forces P1
    profiles: list[str] = Field(default_factory=lambda: ["*"])
    selectors: DeadlineSelector | None = None  # None: only when a rule or algorithm names it


class ParamCondition(_Strict):
    eq: Any = None
    ne: Any = None
    lt: float | None = None
    le: float | None = None
    gt: float | None = None
    ge: float | None = None
    version_lt: str | None = None
    version_ge: str | None = None
    in_: list[Any] | None = Field(default=None, alias="in")


class RuleMatch(_Strict):
    protocols: list[str] | None = None
    roles: list[str] | None = None
    raw_names: list[str] | None = None
    algorithm_ids: list[str] | None = None
    algorithm_status: list[Status] | None = None
    quantum_vulnerable: bool | None = None
    params: dict[str, Any] = Field(default_factory=dict)


class Rule(_Strict):
    id: str
    title: str
    description: str
    match: RuleMatch
    use: Use | None = None  # default: derived from the observation role
    vulnerability: float | None = Field(default=None, ge=0, le=1)  # overrides V
    deadlines: list[str] = Field(default_factory=list)
    upgradability: UpgradabilityName | None = None  # overrides the asset's U and y
    remediation: str
    suppressed_by: list[str] = Field(default_factory=list)


class Remediation(_Strict):
    id: str
    title: str
    summary: str
    steps: list[str]
    verify: str  # a command; {host}, {port} and {location} are filled in


class VulnerabilityWhen(_Strict):
    status: list[Status] | None = None
    quantum_vulnerable: bool | None = None
    advisory: bool | None = None  # algorithm is on an advisory watchlist
    use: list[Use] | None = None


class VulnerabilityClass(_Strict):
    when: VulnerabilityWhen
    value: float = Field(ge=0, le=1)
    label: str


class DeadlineBucket(_Strict):
    max_days: int | None = None
    max_years: int | None = None  # compared with whole years remaining
    value: float = Field(ge=0, le=1)


class Weights(_Strict):
    M: float
    E: float
    U: float
    D: float


class PriorityBands(_Strict):
    P1: int = 70
    P2: int = 40
    P3: int = 20
    hard_deadline_days: int = 180


class RiskConfig(_Strict):
    weights: Weights
    vulnerability: list[VulnerabilityClass]
    exposure: dict[str, float]
    upgrade_difficulty: dict[str, float]
    migration_years: dict[str, float]
    criticality: dict[str, float]
    deadline_buckets: list[DeadlineBucket]
    deadline_default: float
    priority_bands: PriorityBands = Field(default_factory=PriorityBands)
    planning_threat_year: int = 2030
    default_trust_lifetime_years: float = 2.0
    asset_score_bonus: float = 5.0


class Profile(_Strict):
    id: str
    title: str
    description: str
    default: bool = False
    planning_threat_year: int | None = None
    status_overrides: dict[str, Status] = Field(default_factory=dict)
    min_vulnerability_quantum_vulnerable: float | None = None
    precautionary: bool = False
    regulations: list[str] = Field(default_factory=list)


class Advisory(_Strict):
    id: str
    title: str
    published: date
    label: Literal["fact", "advisory", "precaution"]
    summary: str
    sources: list[str] = Field(default_factory=list)


class TimelineItem(_Strict):
    date: date
    title: str
    source: str


class WaveMatch(_Strict):
    rules: list[str] | None = None
    uses: list[Use] | None = None
    upgradability: list[UpgradabilityName] | None = None
    roles: list[str] | None = None


class Wave(_Strict):
    wave: int
    title: str
    when: str
    description: str
    match: WaveMatch


class Reference(_Strict):
    title: str
    regulation: str
    url: str | None = None


class Mappings(_Strict):
    references: dict[str, Reference]
    rules: dict[str, list[str]]


class ChangelogEntry(_Strict):
    version: str
    date: date
    changes: list[str]


class PolicyBundle(_Strict):
    schema_version: int
    policy_version: str
    title: str
    license: str
    issued_at: datetime
    expires_at: datetime
    changelog: list[ChangelogEntry]
    sources: list[Source]
    profiles: list[Profile]
    deadlines: list[Deadline]
    algorithms: list[Algorithm]
    rules: list[Rule]
    remediations: list[Remediation]
    risk: RiskConfig
    mappings: Mappings
    advisories: list[Advisory] = Field(default_factory=list)
    timeline: list[TimelineItem] = Field(default_factory=list)
    waves: list[Wave] = Field(default_factory=list)

    @field_validator("policy_version")
    @classmethod
    def _version_format(cls, value: str) -> str:
        if not _VERSION.match(value):
            raise ValueError("policy_version must look like YYYY.MM.N")
        return value

    def check_references(self) -> list[str]:
        """Cross-reference checks the JSON schema cannot express."""
        problems: list[str] = []
        alg_ids = [a.id for a in self.algorithms]
        deadline_ids = {d.id for d in self.deadlines}
        remediation_ids = {r.id for r in self.remediations}
        rule_ids = [r.id for r in self.rules]
        source_ids = {s.id for s in self.sources}
        profile_ids = {p.id for p in self.profiles}
        for kind, ids in (("algorithm", alg_ids), ("rule", rule_ids)):
            dupes = {i for i in ids if ids.count(i) > 1}
            if dupes:
                problems.append(f"duplicate {kind} ids: {sorted(dupes)}")
        for alg in self.algorithms:
            problems += [
                f"algorithm {alg.id}: unknown deadline {d}"
                for d in alg.deadlines
                if d not in deadline_ids
            ]
            problems += [
                f"algorithm {alg.id}: unknown source {s}"
                for s in alg.sources
                if s not in source_ids
            ]
        for rule in self.rules:
            if rule.remediation not in remediation_ids:
                problems.append(f"rule {rule.id}: unknown remediation {rule.remediation}")
            problems += [
                f"rule {rule.id}: unknown deadline {d}"
                for d in rule.deadlines
                if d not in deadline_ids
            ]
            problems += [
                f"rule {rule.id}: unknown suppressing rule {s}"
                for s in rule.suppressed_by
                if s not in rule_ids
            ]
            for alg_id in rule.match.algorithm_ids or []:
                if alg_id not in alg_ids:
                    problems.append(f"rule {rule.id}: unknown algorithm {alg_id}")
            if rule.id not in self.mappings.rules:
                problems.append(f"rule {rule.id}: no regulatory mapping")
        for rule_id, refs in self.mappings.rules.items():
            problems += [
                f"mapping {rule_id}: unknown reference {r}"
                for r in refs
                if r not in self.mappings.references
            ]
        for deadline in self.deadlines:
            if deadline.source not in source_ids:
                problems.append(f"deadline {deadline.id}: unknown source {deadline.source}")
            problems += [
                f"deadline {deadline.id}: unknown profile {p}"
                for p in deadline.profiles
                if p != "*" and p not in profile_ids
            ]
        for profile in self.profiles:
            problems += [
                f"profile {profile.id}: unknown algorithm {a}"
                for a in profile.status_overrides
                if a not in alg_ids
            ]
        if sum(1 for p in self.profiles if p.default) != 1:
            problems.append("exactly one profile must be the default")
        for advisory in self.advisories:
            problems += [
                f"advisory {advisory.id}: unknown source {s}"
                for s in advisory.sources
                if s not in source_ids
            ]
        return problems


class RiskAcceptanceEntry(_Strict):
    finding: str  # finding key
    owner: str
    reason: str
    until: date


class LocalOverrides(_Strict):
    """``policy.local.yaml``: may only make rules stricter, or record risk acceptances."""

    status_overrides: dict[str, Status] = Field(default_factory=dict)
    risk_acceptances: list[RiskAcceptanceEntry] = Field(default_factory=list)
