"""Data model (spec 5.1). Pydantic v2 models, persisted to SQLite by :mod:`spektri.core.store`."""

from __future__ import annotations

from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from spektri.core.ids import uuid7


def utcnow() -> datetime:
    return datetime.now(UTC)


class Role(StrEnum):
    KEY_EXCHANGE = "key-exchange"
    SIGNATURE = "signature"
    CERTIFICATE = "certificate"
    CIPHER = "cipher"
    HASH = "hash"
    LIBRARY = "library"
    PROTOCOL = "protocol"


class AssetType(StrEnum):
    ENDPOINT = "endpoint"
    HOST = "host"
    REPO = "repo"
    APP = "app"
    KMS = "kms"
    APPLIANCE = "appliance"
    DEVICE = "device"


class Criticality(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Upgradability(StrEnum):
    CONFIG = "config"
    PACKAGE = "package"
    VENDOR = "vendor"
    FIRMWARE = "firmware"
    HARDWARE = "hardware"


class Exposure(StrEnum):
    INTERNET = "internet"
    PARTNER = "partner"
    INTERNAL = "internal"
    ISOLATED = "isolated"


class FindingStatus(StrEnum):
    OPEN = "open"
    ACCEPTED = "accepted"
    FIXED = "fixed"
    FALSE_POSITIVE = "false_positive"


class Priority(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=False, use_enum_values=False)


class ScanRun(_Model):
    id: str = Field(default_factory=uuid7)
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
    tool_version: str
    policy_version: str
    policy_sha256: str
    scope_sha256: str
    profiles: list[str] = Field(default_factory=list)
    operator: str
    collectors: list[str] = Field(default_factory=list)
    status: str = "running"
    as_of: date


class Asset(_Model):
    id: str
    name: str
    type: AssetType = AssetType.ENDPOINT
    owner: str | None = None
    business_service: str | None = None
    criticality: Criticality = Criticality.MEDIUM
    dora_cif: bool = False
    nis2_scope: bool = False
    data_shelf_life_years: float = 7.0
    upgradability: Upgradability = Upgradability.PACKAGE
    exposure: Exposure = Exposure.INTERNAL
    tags: list[str] = Field(default_factory=list)


class Location(_Model):
    asset_id: str
    kind: str  # host:port, file:line, ARN, package
    value: str


class Observation(_Model):
    """A raw fact seen by a collector. Collectors never score."""

    id: str = Field(default_factory=uuid7)
    run_id: str = ""
    collector: str
    location: str  # host:port, redactable
    host: str = ""
    port: int | None = None
    protocol: str
    role: Role
    raw_name: str
    params: dict[str, Any] = Field(default_factory=dict)
    evidence: str = ""
    observed_at: datetime = Field(default_factory=utcnow)
    # Filled in by the normaliser from the policy's aliases.
    algorithm_id: str | None = None
    asset_id: str | None = None


class CryptoAsset(_Model):
    algorithm_id: str
    primitive: str
    parameter_set: str | None = None
    hybrid_components: list[str] = Field(default_factory=list)
    quantum_vulnerable: bool
    nist_quantum_security_level: int


class Factors(_Model):
    V: float
    M: float
    E: float
    U: float
    D: float
    C: float
    # Inputs, kept so a reader can check the arithmetic.
    x: float
    y: float
    z: float


class RiskAcceptance(_Model):
    owner: str
    reason: str
    until: date
    recorded_at: datetime = Field(default_factory=utcnow)


class Finding(_Model):
    id: str = Field(default_factory=uuid7)
    key: str  # stable across runs
    run_id: str = ""
    observation_id: str
    asset_id: str
    location: str
    rule_id: str
    title: str
    algorithm_id: str | None = None
    observed_value: str
    status: FindingStatus = FindingStatus.OPEN
    score: int
    priority: Priority
    factors: Factors
    deadline: date | None = None
    deadline_id: str | None = None
    deadline_source: str | None = None
    deadline_hard: bool = False
    remediation_id: str | None = None
    regulatory_refs: list[str] = Field(default_factory=list)
    wave: int | None = None
    use: str = ""
    upgradability: Upgradability = Upgradability.PACKAGE
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)
    risk_acceptance: RiskAcceptance | None = None
    evidence: str = ""


class CoverageRecord(_Model):
    collector: str
    location: str
    status: str  # ok, refused, unreachable, timeout, not-tls, not-ssh, error
    detail: str = ""


class AuditEvent(_Model):
    seq: int
    ts: datetime
    actor: str
    action: str
    target: str
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    hash: str


class PolicyVersion(_Model):
    version: str
    sha256: str
    signers: list[str]
    issued_at: datetime
    expires_at: datetime
