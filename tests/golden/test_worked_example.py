"""Spec 5.3 worked example, reproduced through the policy bundle and the risk engine.

An internet-facing server on OpenSSL 3.0 using only X25519, holding 10-year data,
fixable by a package upgrade, on a critical asset:
V = 0.85, M = min(1, (10 + 1) / 4) = 1, E = 1, U = 0.3, D = 0.5, C = 1 -> 62 (P2).
A P-256 intermediate in the same chain is a separate finding with D = 1.0 and the
hard-deadline rule makes it P1.
"""

from __future__ import annotations

import json
from pathlib import Path

from conftest import AS_OF
from spektri.core.models import (
    Asset,
    Criticality,
    Exposure,
    Observation,
    Priority,
    Role,
    Upgradability,
)
from spektri.policy.effective import EffectivePolicy
from spektri.risk.engine import RiskEngine

GOLDEN = Path(__file__).with_name("worked_example.json")
LOCATION = "pay.example.eu:443"


def _asset() -> Asset:
    return Asset(
        id="asset-pay",
        name="Payments API",
        criticality=Criticality.CRITICAL,
        data_shelf_life_years=10,
        upgradability=Upgradability.PACKAGE,
        exposure=Exposure.INTERNET,
    )


def _observations() -> list[Observation]:
    common = {
        "run_id": "run-1",
        "location": LOCATION,
        "host": "pay.example.eu",
        "port": 443,
        "protocol": "tls",
        "asset_id": "asset-pay",
    }
    return [
        Observation(
            collector="tls",
            role=Role.KEY_EXCHANGE,
            raw_name="x25519",
            params={
                "negotiated": True,
                "primary": True,
                "hybrid_supported": False,
                "codepoint": "0x001d",
            },
            **common,
        ),
        Observation(
            collector="tls",
            role=Role.CERTIFICATE,
            raw_name="secp256r1",
            params={
                "curve": "secp256r1",
                "key_bits": 256,
                "is_ca": True,
                "position": 1,
                "is_root": False,
                "not_after": "2031-06-30",
                "primary": True,
                "fingerprint_sha256": "ab" * 32,
            },
            **common,
        ),
    ]


def _run(effective: EffectivePolicy) -> dict[str, dict[str, object]]:
    engine = RiskEngine(effective, AS_OF)
    result = engine.run(_observations(), {"asset-pay": _asset()})
    return {
        f.rule_id: {
            "score": f.score,
            "priority": f.priority.value,
            "factors": f.factors.model_dump(),
            "deadline": str(f.deadline),
        }
        for f in result.findings
    }


def test_x25519_only_server_scores_62_p2(effective: EffectivePolicy) -> None:
    findings = _run(effective)
    kex = findings["SPK-TLS-KEX-001"]
    assert kex["score"] == 62
    assert kex["priority"] == Priority.P2.value
    factors = kex["factors"]
    assert isinstance(factors, dict)
    assert (factors["V"], factors["M"], factors["E"], factors["U"], factors["D"], factors["C"]) == (
        0.85,
        1.0,
        1.0,
        0.3,
        0.5,
        1.0,
    )
    assert (factors["x"], factors["y"], factors["z"]) == (10, 1.0, 4)


def test_p256_intermediate_is_p1_through_the_hard_deadline(effective: EffectivePolicy) -> None:
    ca = _run(effective)["SPK-PKI-001"]
    assert ca["priority"] == Priority.P1.value
    factors = ca["factors"]
    assert isinstance(factors, dict)
    assert factors["D"] == 1.0
    assert ca["deadline"] == "2027-03-15"


def test_matches_golden_snapshot(effective: EffectivePolicy) -> None:
    """Any change in scoring shows up as a diff of this file (regenerate deliberately)."""
    assert _run(effective) == json.loads(GOLDEN.read_text(encoding="utf-8"))
