"""Risk score properties (spec 10): monotonic in V, deterministic, bounded 0-100."""

from __future__ import annotations

import datetime as dt

from hypothesis import given, settings
from hypothesis import strategies as st

from conftest import AS_OF
from spektri.core.models import Asset, Criticality, Exposure, Observation, Role, Upgradability
from spektri.policy.effective import EffectivePolicy
from spektri.policy.loader import builtin_policy
from spektri.policy.model import DeadlineBucket, Weights
from spektri.risk import mosca
from spektri.risk.engine import RiskEngine

WEIGHTS = Weights(M=0.35, E=0.20, U=0.20, D=0.25)
unit = st.floats(min_value=0.0, max_value=1.0, allow_nan=False)
EFFECTIVE = EffectivePolicy(builtin_policy().bundle)


@given(v1=unit, v2=unit, m=unit, e=unit, u=unit, d=unit, c=unit)
def test_score_is_monotonic_in_v(
    v1: float, v2: float, m: float, e: float, u: float, d: float, c: float
) -> None:
    low, high = sorted((v1, v2))
    assert mosca.score(low, m, e, u, d, c, WEIGHTS) <= mosca.score(high, m, e, u, d, c, WEIGHTS)


@given(v=unit, m=unit, e=unit, u=unit, d=unit, c=unit)
def test_score_is_bounded_and_deterministic(
    v: float, m: float, e: float, u: float, d: float, c: float
) -> None:
    first = mosca.score(v, m, e, u, d, c, WEIGHTS)
    assert 0 <= first <= 100
    assert first == mosca.score(v, m, e, u, d, c, WEIGHTS)


@given(v=unit, m=unit, e=unit, u=unit, d=unit)
def test_approved_crypto_scores_zero(v: float, m: float, e: float, u: float, d: float) -> None:
    assert mosca.score(0.0, m, e, u, d, 1.0, WEIGHTS) == 0
    assert mosca.score(v, m, e, u, d, 0.0, WEIGHTS) == 0


@given(x=st.floats(0, 50), y=st.floats(0, 10), z=st.floats(-5, 30))
def test_mosca_urgency_is_a_unit_value(x: float, y: float, z: float) -> None:
    assert 0.0 <= mosca.mosca(x, y, z) <= 1.0


def test_worked_example_arithmetic() -> None:
    assert mosca.mosca(10, 1, 4) == 1.0
    assert mosca.score(0.85, 1.0, 1.0, 0.3, 0.5, 1.0, WEIGHTS) == 62
    assert mosca.round_half_up(61.5) == 62 and mosca.round_half_up(62.49) == 62


def test_deadline_buckets() -> None:
    buckets = [
        DeadlineBucket(max_days=180, value=1.0),
        DeadlineBucket(max_years=1, value=0.8),
        DeadlineBucket(max_years=3, value=0.5),
        DeadlineBucket(max_years=5, value=0.3),
    ]
    assert mosca.deadline_factor(97, buckets, 0.1) == 1.0
    assert mosca.deadline_factor(300, buckets, 0.1) == 0.8
    assert mosca.deadline_factor(1120, buckets, 0.1) == 0.5  # 3.07 years counts as 3 whole years
    assert mosca.deadline_factor(4000, buckets, 0.1) == 0.1
    assert mosca.deadline_factor(None, buckets, 0.1) == 0.1


@given(scores=st.lists(st.integers(0, 100), min_size=1, max_size=20), high=st.integers(0, 20))
def test_asset_score_is_capped(scores: list[int], high: int) -> None:
    result = mosca.asset_score(scores, high)
    assert max(scores) <= result <= 100


@settings(max_examples=40, deadline=None)
@given(
    shelf=st.sampled_from([2, 7, 10, 25]),
    crit=st.sampled_from(list(Criticality)),
    exposure=st.sampled_from(list(Exposure)),
    upg=st.sampled_from(list(Upgradability)),
    days=st.integers(0, 3000),
)
def test_engine_is_deterministic(
    shelf: int, crit: Criticality, exposure: Exposure, upg: Upgradability, days: int
) -> None:
    as_of = AS_OF + dt.timedelta(days=days)
    asset = Asset(
        id="a",
        name="a",
        criticality=crit,
        exposure=exposure,
        upgradability=upg,
        data_shelf_life_years=shelf,
    )
    obs = Observation(
        id="o",
        run_id="r",
        collector="tls",
        location="h:443",
        host="h",
        port=443,
        protocol="tls",
        role=Role.KEY_EXCHANGE,
        raw_name="x25519",
        asset_id="a",
        params={"negotiated": True, "hybrid_supported": False, "primary": True},
    )

    def run() -> list[tuple[str, int, str]]:
        result = RiskEngine(EFFECTIVE, as_of).run([obs.model_copy()], {"a": asset})
        return [(f.key, f.score, f.priority.value) for f in result.findings]

    first = run()
    assert first == run()
    assert all(0 <= score <= 100 for _, score, _ in first)
