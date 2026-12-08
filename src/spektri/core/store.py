"""SQLite inventory (spec 4.1, 5.1).

The database file is created with owner-only permissions. Encryption with SQLCipher
is a v0.3 item; until then the file holds metadata only (no keys, no secrets) and is
protected by file permissions.
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from spektri.core.errors import SpektriError
from spektri.core.models import (
    Asset,
    CoverageRecord,
    Factors,
    Finding,
    FindingStatus,
    Observation,
    Priority,
    RiskAcceptance,
    Role,
    ScanRun,
    Upgradability,
)

SCHEMA_VERSION = 1
DEFAULT_KEEP_RUNS = 20
MIN_KEY_PREFIX = 6  # shortest finding-key prefix `spektri accept` takes

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT, tool_version TEXT NOT NULL,
    policy_version TEXT NOT NULL, policy_sha256 TEXT NOT NULL, scope_sha256 TEXT NOT NULL,
    profiles TEXT NOT NULL, operator TEXT NOT NULL, collectors TEXT NOT NULL,
    status TEXT NOT NULL, as_of TEXT NOT NULL, scope_json TEXT, summary_json TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE, id TEXT NOT NULL,
    data TEXT NOT NULL, PRIMARY KEY (run_id, id)
);
CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    collector TEXT NOT NULL, location TEXT NOT NULL, host TEXT NOT NULL, port INTEGER,
    protocol TEXT NOT NULL, role TEXT NOT NULL, raw_name TEXT NOT NULL,
    algorithm_id TEXT, asset_id TEXT, params TEXT NOT NULL, evidence TEXT NOT NULL,
    observed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS observations_run ON observations(run_id);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    key TEXT NOT NULL, rule_id TEXT NOT NULL, asset_id TEXT NOT NULL, priority TEXT NOT NULL,
    score INTEGER NOT NULL, status TEXT NOT NULL, first_seen TEXT NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS findings_key ON findings(key);
CREATE TABLE IF NOT EXISTS coverage (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE, collector TEXT NOT NULL,
    location TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS acceptances (
    finding_key TEXT PRIMARY KEY, owner TEXT NOT NULL, reason TEXT NOT NULL,
    until TEXT NOT NULL, recorded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    target TEXT NOT NULL, details TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
"""


def _dt(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat() if value else None


def _parse_dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


class Store:
    def __init__(self, path: Path) -> None:
        self.path = path
        new = not path.exists()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if new:
            # Create the file with 0600 before SQLite writes anything into it.
            fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
            os.close(fd)
        self.conn = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        self.conn.execute("COMMIT")

    # -- meta --------------------------------------------------------------------------
    def get_meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else None

    def set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    # -- runs --------------------------------------------------------------------------
    def create_run(self, run: ScanRun, scope_json: str | None = None) -> None:
        self.conn.execute(
            "INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                run.id,
                _dt(run.started_at),
                _dt(run.finished_at),
                run.tool_version,
                run.policy_version,
                run.policy_sha256,
                run.scope_sha256,
                json.dumps(run.profiles),
                run.operator,
                json.dumps(run.collectors),
                run.status,
                run.as_of.isoformat(),
                scope_json,
                None,
            ),
        )

    def finish_run(self, run_id: str, status: str) -> None:
        self.conn.execute(
            "UPDATE runs SET finished_at = ?, status = ? WHERE id = ?",
            (_dt(datetime.now(UTC)), status, run_id),
        )

    def _row_to_run(self, row: sqlite3.Row) -> ScanRun:
        return ScanRun(
            id=row["id"],
            started_at=_parse_dt(row["started_at"]) or datetime.now(UTC),
            finished_at=_parse_dt(row["finished_at"]),
            tool_version=row["tool_version"],
            policy_version=row["policy_version"],
            policy_sha256=row["policy_sha256"],
            scope_sha256=row["scope_sha256"],
            profiles=json.loads(row["profiles"]),
            operator=row["operator"],
            collectors=json.loads(row["collectors"]),
            status=row["status"],
            as_of=date.fromisoformat(row["as_of"]),
        )

    def get_run(self, run_id: str | None = None) -> ScanRun | None:
        """A run by id or id prefix; the latest finished run when ``run_id`` is None."""
        if run_id is None:
            row = self.conn.execute(
                "SELECT * FROM runs WHERE status != 'running' ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
        else:
            # A literal prefix: LIKE would treat '%' and '_' in the argument as wildcards.
            prefix = run_id.strip()
            if not prefix:
                raise SpektriError("give a run id or a prefix of one")
            rows = self.conn.execute(
                "SELECT * FROM runs WHERE substr(id, 1, ?) = ? ORDER BY started_at DESC",
                (len(prefix), prefix),
            ).fetchall()
            if len(rows) > 1 and not any(r["id"] == prefix for r in rows):
                raise SpektriError(f"{prefix!r} matches {len(rows)} runs; give more of the run id")
            row = next((r for r in rows if r["id"] == prefix), rows[0] if rows else None)
        return self._row_to_run(row) if row else None

    def set_run_summary(self, run_id: str, summary: dict[str, Any]) -> None:
        self.conn.execute(
            "UPDATE runs SET summary_json = ? WHERE id = ?",
            (json.dumps(summary, sort_keys=True, default=str), run_id),
        )

    def get_run_summary(self, run_id: str) -> dict[str, Any]:
        row = self.conn.execute("SELECT summary_json FROM runs WHERE id = ?", (run_id,)).fetchone()
        if not row or not row["summary_json"]:
            return {}
        result: dict[str, Any] = json.loads(row["summary_json"])
        return result

    def get_run_scope_json(self, run_id: str) -> str | None:
        row = self.conn.execute("SELECT scope_json FROM runs WHERE id = ?", (run_id,)).fetchone()
        return row["scope_json"] if row else None

    def list_runs(self) -> list[ScanRun]:
        rows = self.conn.execute("SELECT * FROM runs ORDER BY started_at DESC").fetchall()
        return [self._row_to_run(r) for r in rows]

    def delete_runs(self, run_ids: Iterable[str]) -> int:
        ids = list(run_ids)
        with self.transaction() as conn:
            for run_id in ids:
                conn.execute("DELETE FROM runs WHERE id = ?", (run_id,))
        return len(ids)

    def apply_retention(self, keep: int = DEFAULT_KEEP_RUNS) -> int:
        runs = self.list_runs()
        return self.delete_runs(r.id for r in runs[keep:])

    # -- assets ------------------------------------------------------------------------
    def save_assets(self, run_id: str, assets: Iterable[Asset]) -> None:
        with self.transaction() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO assets VALUES (?,?,?)",
                [(run_id, a.id, a.model_dump_json()) for a in assets],
            )

    def get_assets(self, run_id: str) -> list[Asset]:
        rows = self.conn.execute(
            "SELECT data FROM assets WHERE run_id = ? ORDER BY id", (run_id,)
        ).fetchall()
        return [Asset.model_validate_json(r["data"]) for r in rows]

    # -- observations ------------------------------------------------------------------
    def save_observations(self, observations: Iterable[Observation]) -> None:
        with self.transaction() as conn:
            conn.executemany(
                "INSERT INTO observations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    (
                        o.id,
                        o.run_id,
                        o.collector,
                        o.location,
                        o.host,
                        o.port,
                        o.protocol,
                        o.role.value,
                        o.raw_name,
                        o.algorithm_id,
                        o.asset_id,
                        json.dumps(o.params, sort_keys=True, default=str),
                        o.evidence,
                        _dt(o.observed_at),
                    )
                    for o in observations
                ],
            )

    def get_observations(self, run_id: str) -> list[Observation]:
        rows = self.conn.execute(
            "SELECT * FROM observations WHERE run_id = ? ORDER BY location, role, raw_name",
            (run_id,),
        ).fetchall()
        return [
            Observation(
                id=r["id"],
                run_id=r["run_id"],
                collector=r["collector"],
                location=r["location"],
                host=r["host"],
                port=r["port"],
                protocol=r["protocol"],
                role=Role(r["role"]),
                raw_name=r["raw_name"],
                algorithm_id=r["algorithm_id"],
                asset_id=r["asset_id"],
                params=json.loads(r["params"]),
                evidence=r["evidence"],
                observed_at=_parse_dt(r["observed_at"]) or datetime.now(UTC),
            )
            for r in rows
        ]

    # -- findings ----------------------------------------------------------------------
    def first_seen(self, key: str) -> datetime | None:
        row = self.conn.execute(
            "SELECT MIN(first_seen) AS fs FROM findings WHERE key = ?", (key,)
        ).fetchone()
        return _parse_dt(row["fs"]) if row and row["fs"] else None

    def save_findings(self, findings: Iterable[Finding]) -> None:
        with self.transaction() as conn:
            conn.executemany(
                "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?)",
                [
                    (
                        f.id,
                        f.run_id,
                        f.key,
                        f.rule_id,
                        f.asset_id,
                        f.priority.value,
                        f.score,
                        f.status.value,
                        _dt(f.first_seen),
                        f.model_dump_json(),
                    )
                    for f in findings
                ],
            )

    def get_findings(self, run_id: str) -> list[Finding]:
        rows = self.conn.execute(
            "SELECT data FROM findings WHERE run_id = ? ORDER BY score DESC, key", (run_id,)
        ).fetchall()
        return [Finding.model_validate_json(r["data"]) for r in rows]

    def find_finding(self, key_or_id: str) -> Finding | None:
        """A finding by id, key, or a unique key prefix of at least MIN_KEY_PREFIX chars."""
        text = key_or_id.strip()
        if not text:
            raise SpektriError("give a finding key or id")
        row = self.conn.execute(
            "SELECT data FROM findings WHERE id = ? OR key = ? ORDER BY rowid DESC LIMIT 1",
            (text, text),
        ).fetchone()
        if row is None:
            if len(text) < MIN_KEY_PREFIX:
                raise SpektriError(
                    f"{text!r} is too short; give at least {MIN_KEY_PREFIX} characters of the "
                    "finding key"
                )
            keys = [
                r["key"]
                for r in self.conn.execute(
                    "SELECT DISTINCT key FROM findings WHERE substr(key, 1, ?) = ?",
                    (len(text), text),
                )
            ]
            if len(keys) > 1:
                raise SpektriError(
                    f"{text!r} matches {len(keys)} findings; give more of the finding key"
                )
            if keys:
                row = self.conn.execute(
                    "SELECT data FROM findings WHERE key = ? ORDER BY rowid DESC LIMIT 1",
                    (keys[0],),
                ).fetchone()
        return Finding.model_validate_json(row["data"]) if row else None

    # -- coverage ----------------------------------------------------------------------
    def save_coverage(self, run_id: str, records: Iterable[CoverageRecord]) -> None:
        with self.transaction() as conn:
            conn.executemany(
                "INSERT INTO coverage VALUES (?,?,?,?,?)",
                [(run_id, c.collector, c.location, c.status, c.detail) for c in records],
            )

    def get_coverage(self, run_id: str) -> list[CoverageRecord]:
        rows = self.conn.execute(
            "SELECT * FROM coverage WHERE run_id = ? ORDER BY location", (run_id,)
        ).fetchall()
        return [
            CoverageRecord(
                collector=r["collector"],
                location=r["location"],
                status=r["status"],
                detail=r["detail"],
            )
            for r in rows
        ]

    # -- risk acceptances --------------------------------------------------------------
    def accept(self, key: str, acceptance: RiskAcceptance) -> None:
        """Record an acceptance; it also marks the finding in the latest run straight away."""
        latest = self.get_run()
        if latest is not None:
            for finding in self.get_findings(latest.id):
                if finding.key == key:
                    finding.status = FindingStatus.ACCEPTED
                    finding.risk_acceptance = acceptance
                    self.conn.execute(
                        "UPDATE findings SET status = ?, data = ? WHERE id = ?",
                        (finding.status.value, finding.model_dump_json(), finding.id),
                    )
        self.conn.execute(
            "INSERT INTO acceptances VALUES (?,?,?,?,?) ON CONFLICT(finding_key) DO UPDATE SET "
            "owner = excluded.owner, reason = excluded.reason, until = excluded.until, "
            "recorded_at = excluded.recorded_at",
            (
                key,
                acceptance.owner,
                acceptance.reason,
                acceptance.until.isoformat(),
                _dt(acceptance.recorded_at),
            ),
        )

    def acceptances(self) -> dict[str, RiskAcceptance]:
        rows = self.conn.execute("SELECT * FROM acceptances").fetchall()
        return {
            r["finding_key"]: RiskAcceptance(
                owner=r["owner"],
                reason=r["reason"],
                until=date.fromisoformat(r["until"]),
                recorded_at=_parse_dt(r["recorded_at"]) or datetime.now(UTC),
            )
            for r in rows
        }

    # -- audit (used by spektri.core.audit) --------------------------------------------
    def last_audit(self) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self.conn.execute(
            "SELECT * FROM audit ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return row

    def insert_audit(self, values: tuple[Any, ...]) -> None:
        self.conn.execute("INSERT INTO audit VALUES (?,?,?,?,?,?,?,?)", values)

    def audit_rows(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT * FROM audit ORDER BY seq").fetchall())

    def purge_all(self) -> None:
        """Delete every run and its data. The audit log is kept (it records the purge)."""
        with self.transaction() as conn:
            conn.execute("DELETE FROM runs")
            conn.execute("DELETE FROM acceptances")


__all__ = [
    "DEFAULT_KEEP_RUNS",
    "Factors",
    "FindingStatus",
    "Priority",
    "Store",
    "Upgradability",
]
