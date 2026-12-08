"""Hash-chained audit log (spec 7).

Covers commands, scope loads and refusals, probe batches, exports and policy
updates. Each entry's hash covers the previous hash, so editing or deleting an
entry breaks the chain, which ``spektri audit show --verify`` detects.
"""

from __future__ import annotations

import getpass
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from spektri.core.models import AuditEvent
from spektri.core.store import Store

GENESIS = "0" * 64


def operator_name() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return "unknown"


def _event_hash(
    prev_hash: str, seq: int, ts: str, actor: str, action: str, target: str, details: dict[str, Any]
) -> str:
    body = json.dumps(
        {
            "seq": seq,
            "ts": ts,
            "actor": actor,
            "action": action,
            "target": target,
            "details": details,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256((prev_hash + body).encode("utf-8")).hexdigest()


@dataclass
class AuditLog:
    store: Store
    actor: str = ""

    def __post_init__(self) -> None:
        if not self.actor:
            self.actor = operator_name()

    def record(self, action: str, target: str = "", **details: Any) -> AuditEvent:
        last = self.store.last_audit()
        prev_hash = last["hash"] if last else GENESIS
        seq = (last["seq"] + 1) if last else 1
        ts = datetime.now(UTC).isoformat()
        clean = json.loads(json.dumps(details, default=str))
        digest = _event_hash(prev_hash, seq, ts, self.actor, action, target, clean)
        self.store.insert_audit(
            (
                seq,
                ts,
                self.actor,
                action,
                target,
                json.dumps(clean, sort_keys=True),
                prev_hash,
                digest,
            )
        )
        return AuditEvent(
            seq=seq,
            ts=datetime.fromisoformat(ts),
            actor=self.actor,
            action=action,
            target=target,
            details=clean,
            prev_hash=prev_hash,
            hash=digest,
        )

    def events(self) -> list[AuditEvent]:
        return [
            AuditEvent(
                seq=r["seq"],
                ts=datetime.fromisoformat(r["ts"]),
                actor=r["actor"],
                action=r["action"],
                target=r["target"],
                details=json.loads(r["details"]),
                prev_hash=r["prev_hash"],
                hash=r["hash"],
            )
            for r in self.store.audit_rows()
        ]

    def verify(self) -> tuple[bool, str]:
        """Recompute the chain. Returns (ok, message)."""
        prev = GENESIS
        expected_seq = None
        for event in self.events():
            if expected_seq is not None and event.seq != expected_seq:
                return False, f"gap in audit log before entry {event.seq}"
            if event.prev_hash != prev:
                return False, f"entry {event.seq} does not link to the previous entry"
            digest = _event_hash(
                event.prev_hash,
                event.seq,
                event.ts.isoformat(),
                event.actor,
                event.action,
                event.target,
                event.details,
            )
            if digest != event.hash:
                return False, f"entry {event.seq} was modified"
            prev = event.hash
            expected_seq = event.seq + 1
        return True, "audit chain intact"
