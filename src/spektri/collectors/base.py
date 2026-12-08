"""Collector plugin interface (spec 4.3).

Collectors register under the ``spektri.collectors`` entry-point group. They observe
and never score: ``collect`` yields :class:`Observation` objects only. Collectors
shipped inside the ``spektri`` distribution are always available; third-party
collectors load only when ``plugins.allow_third_party: true`` is set.
"""

from __future__ import annotations

import abc
import asyncio
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass, field
from importlib.metadata import entry_points
from pathlib import Path
from typing import ClassVar

from spektri.core.audit import AuditLog
from spektri.core.models import CoverageRecord, Observation
from spektri.core.ratelimit import RateLimiter
from spektri.core.redact import Redactor
from spektri.core.safeio import PrivateKeyMarker, SafeText, open_readonly
from spektri.core.scope import AuthorizedEndpoint, ScopeGuard

ENTRY_POINT_GROUP = "spektri.collectors"

# Every data class a collector may declare. CI checks each collector against this list.
DATA_CLASS_ALLOWLIST = frozenset(
    {
        "public_cert",  # certificates a server presents to any client
        "tls_handshake_metadata",  # versions, groups, cipher suites from Hello messages
        "ssh_kexinit",  # the server's plaintext algorithm lists
        "service_banner",  # software/version strings a server announces unauthenticated
        "config_directive",  # crypto settings in config files (v0.3)
        "dependency_manifest",  # lockfile package names and versions (v0.3)
        "source_crypto_call",  # crypto API calls and parameters in source (v0.3)
        "kms_key_metadata",  # key type, size, rotation; never key material (v1.0)
    }
)


@dataclass
class CollectorContext:
    run_id: str
    guard: ScopeGuard
    rate_limiter: RateLimiter
    audit: AuditLog | None = None
    redactor: Redactor = field(default_factory=Redactor)
    cancel: asyncio.Event = field(default_factory=asyncio.Event)
    tool_version: str = ""
    deep: bool = False
    coverage: list[CoverageRecord] = field(default_factory=list)
    open_file: Callable[..., SafeText | PrivateKeyMarker] = open_readonly

    @property
    def timeout(self) -> float:
        return self.rate_limiter.timeout

    def record_coverage(self, collector: str, location: str, status: str, detail: str = "") -> None:
        self.coverage.append(
            CoverageRecord(collector=collector, location=location, status=status, detail=detail)
        )


class Collector(abc.ABC):
    name: ClassVar[str]
    kind: ClassVar[str]  # network, code, config, cloud
    version: ClassVar[str]
    protocols: ClassVar[tuple[str, ...]] = ()

    @abc.abstractmethod
    def required_permissions(self) -> list[str]:
        """Human-readable list shown to the user before the run."""

    def validate_targets(
        self, targets: Sequence[AuthorizedEndpoint], scope: ScopeGuard
    ) -> list[AuthorizedEndpoint]:
        """Re-check every target with the Scope Guard; raises on any out-of-scope target."""
        for target in targets:
            scope.assert_connect_allowed(target.ip, target.port)
        return [t for t in targets if t.protocol in self.protocols]

    @abc.abstractmethod
    def collect(
        self, targets: Sequence[AuthorizedEndpoint], ctx: CollectorContext
    ) -> AsyncIterator[Observation]:
        """Observe the targets. Honours ctx.rate_limiter, ctx.timeout and ctx.cancel."""

    @abc.abstractmethod
    def data_classes_touched(self) -> frozenset[str]:
        """What this collector reads, e.g. ``public_cert``."""


def builtin_collectors() -> dict[str, type[Collector]]:
    from spektri.collectors.network.ssh import SSHCollector  # noqa: PLC0415
    from spektri.collectors.network.tls import TLSCollector  # noqa: PLC0415

    return {TLSCollector.name: TLSCollector, SSHCollector.name: SSHCollector}


def load_collectors(allow_third_party: bool = False) -> dict[str, type[Collector]]:
    """Built-in collectors plus, only if allowed, third-party entry points."""
    found = builtin_collectors()
    if not allow_third_party:
        return found
    for ep in entry_points(group=ENTRY_POINT_GROUP):
        if ep.dist is not None and ep.dist.name == "spektri":
            continue
        cls = ep.load()
        if not (isinstance(cls, type) and issubclass(cls, Collector)):
            continue
        undeclared = cls().data_classes_touched() - DATA_CLASS_ALLOWLIST
        if undeclared:
            raise ValueError(
                f"collector {ep.name} touches undeclared data classes: {sorted(undeclared)}"
            )
        found[cls.name] = cls
    return found


def read_root_relative(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)
