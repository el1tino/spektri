"""Factor arithmetic for the risk score (spec 5.3). All factors are in [0, 1].

    M = min(1, (x + y) / max(1, z))
    Score = round(100 * V * (wM*M + wE*E + wU*U + wD*D) * C)

* x: data shelf life in years (key establishment) or remaining trust lifetime
  (signatures: certificate, root or firmware).
* y: migration years for the upgradability class.
* z: years left until the planning threat year, counted in calendar years
  (2030 - 2026 = 4, as in the spec's worked example).

The deadline factor D compares *whole years remaining* (rounded down) with the year
buckets, and exact days with the day bucket. That convention is stated in the policy.
"""

from __future__ import annotations

import math
from datetime import date
from decimal import ROUND_HALF_UP, Decimal

from spektri.policy.model import DeadlineBucket, Weights

DAYS_PER_YEAR = 365.25


def whole_years(days: int) -> int:
    return max(0, math.floor(days / DAYS_PER_YEAR))


def years_until(target: date, as_of: date) -> float:
    return max(0.0, (target - as_of).days / DAYS_PER_YEAR)


def threat_horizon(planning_threat_year: int, as_of: date) -> float:
    return float(planning_threat_year - as_of.year)


def mosca(x: float, y: float, z: float) -> float:
    return min(1.0, (x + y) / max(1.0, z))


def deadline_factor(days_left: int | None, buckets: list[DeadlineBucket], default: float) -> float:
    if days_left is None:
        return default
    for bucket in buckets:
        if bucket.max_days is not None and days_left <= bucket.max_days:
            return bucket.value
        if bucket.max_years is not None and whole_years(days_left) <= bucket.max_years:
            return bucket.value
    return default


def round_half_up(value: float) -> int:
    return int(Decimal(repr(value)).quantize(Decimal(1), rounding=ROUND_HALF_UP))


def score(v: float, m: float, e: float, u: float, d: float, c: float, weights: Weights) -> int:
    raw = 100.0 * v * (weights.M * m + weights.E * e + weights.U * u + weights.D * d) * c
    return max(0, min(100, round_half_up(raw)))


def asset_score(finding_scores: list[int], high_priority_count: int, bonus: float = 5.0) -> int:
    if not finding_scores:
        return 0
    value = max(finding_scores) + bonus * math.log2(1 + high_priority_count)
    return min(100, round_half_up(value))
