"""Connection rate limiting (spec 7).

Defaults: 10 new connections per second overall, 1 concurrent connection per host,
5 s timeout, with jitter. Raising any of them requires ``--i-accept-load``.
"""

from __future__ import annotations

import asyncio
import math
import random
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

from spektri.core.errors import SpektriError

DEFAULT_RATE = 10.0
DEFAULT_PER_HOST = 1
DEFAULT_TIMEOUT = 5.0
DEFAULT_JITTER = 0.05


@dataclass(frozen=True)
class RateLimits:
    rate: float = DEFAULT_RATE  # new connections per second, all hosts together
    per_host: int = DEFAULT_PER_HOST
    timeout: float = DEFAULT_TIMEOUT
    jitter: float = DEFAULT_JITTER  # max random delay before each connection, seconds

    def check(self, accept_load: bool) -> None:
        """Refuse limits above the safe defaults unless the operator accepted the load."""
        # NaN compares false with everything, so it would slip past both checks below and
        # switch rate limiting off. Infinite values are refused for the same reason.
        if not all(math.isfinite(v) for v in (self.rate, self.per_host, self.timeout, self.jitter)):
            raise SpektriError("rate limits must be finite numbers")
        heavier = self.rate > DEFAULT_RATE or self.per_host > DEFAULT_PER_HOST
        if heavier and not accept_load:
            raise SpektriError(
                "raising the rate limit above 10 connections/s or 1 connection per host "
                "requires --i-accept-load"
            )
        if self.rate <= 0 or self.per_host < 1 or self.timeout <= 0 or self.jitter < 0:
            raise SpektriError("rate limits must be positive")


@dataclass
class RateLimiter:
    limits: RateLimits = field(default_factory=RateLimits)
    _tokens: float = field(init=False)
    _last: float = field(init=False)
    _lock: asyncio.Lock | None = field(init=False, default=None)
    _host_sems: dict[str, asyncio.Semaphore] = field(init=False, default_factory=dict)
    connections: int = field(init=False, default=0)
    # (monotonic time, host) of every connection start, for tests and the audit summary.
    log: list[tuple[float, str]] = field(init=False, default_factory=list)

    def __post_init__(self) -> None:
        self._tokens = 1.0
        self._last = time.monotonic()

    @property
    def timeout(self) -> float:
        return self.limits.timeout

    def _host_sem(self, host: str) -> asyncio.Semaphore:
        sem = self._host_sems.get(host)
        if sem is None:
            sem = asyncio.Semaphore(self.limits.per_host)
            self._host_sems[host] = sem
        return sem

    async def _take_token(self) -> None:
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            # Token bucket with a burst of one: connections start at most `rate` per second.
            while True:
                now = time.monotonic()
                self._tokens = min(1.0, self._tokens + (now - self._last) * self.limits.rate)
                self._last = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                await asyncio.sleep((1.0 - self._tokens) / self.limits.rate)

    @asynccontextmanager
    async def slot(self, host: str) -> AsyncIterator[None]:
        """Hold a connection slot for ``host`` for the lifetime of one connection."""
        async with self._host_sem(host):
            await self._take_token()
            if self.limits.jitter:
                await asyncio.sleep(random.uniform(0, self.limits.jitter))  # noqa: S311 - not crypto
            self.connections += 1
            self.log.append((time.monotonic(), host))
            yield
