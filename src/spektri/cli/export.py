"""``spektri export``: one zip with a run's reports, ready to send to a consultant.

The zip holds the HTML and JSON reports, a manifest with their SHA-256 hashes and a short
README. It never holds the database, the audit log, the scope file or the redaction key.
In ``share`` mode (the default) host names, IP addresses and people's names are replaced
by pseudonyms that only this machine can map back.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from spektri import __version__
from spektri.cli.common import audit_log, load_policy
from spektri.core.errors import SpektriError
from spektri.core.models import ScanRun
from spektri.core.redact import RedactionMode, Redactor
from spektri.core.store import Store
from spektri.report.context import ReportInputs, build_context
from spektri.report.render import render_html, render_json

EXPORT_FORMAT = "spektri-export/1"

README = """\
Spektri results
===============

This zip was made with "spektri export" on {created} (Spektri {version}).

  report.html    the report; open it in any web browser
  report.json    the same results for tools
  MANIFEST.json  versions, the scan run, and the SHA-256 hash of each file

{redaction}
"""

REDACTION_NOTE = {
    RedactionMode.SHARE: (
        "Host names, IP addresses, paths and people's names are replaced by pseudonyms\n"
        "such as host-3f2a9c41d0. The same host always gets the same pseudonym, but only\n"
        "the computer that ran the scan can map it back; its full report stays there."
    ),
    RedactionMode.STANDARD: (
        "Host names and IP addresses are included. People's names and e-mail addresses\n"
        "from certificates are removed."
    ),
}


@dataclass(frozen=True)
class ExportResult:
    path: Path
    files: dict[str, str]  # name in the zip -> SHA-256


def default_export_path(run: ScanRun, directory: Path = Path()) -> Path:
    return directory / f"spektri-results-{run.started_at:%Y-%m-%d}-{run.id[:8]}.zip"


def export_run(
    store: Store,
    run: ScanRun,
    output: Path,
    mode: RedactionMode = RedactionMode.SHARE,
    profiles: list[str] | None = None,
    local: Path | None = None,
) -> ExportResult:
    loaded, effective = load_policy(profiles or run.profiles, local)
    ctx = build_context(
        ReportInputs.from_store(store, run), loaded, effective, Redactor.for_mode(mode), "tech"
    )
    created = datetime.now(UTC).replace(microsecond=0)
    files = {
        "report.html": render_html(ctx).encode("utf-8"),
        "report.json": render_json(ctx).encode("utf-8"),
        "README.txt": README.format(
            created=created.isoformat(), version=__version__, redaction=REDACTION_NOTE[mode]
        ).encode("utf-8"),
    }
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    manifest = {
        "format": EXPORT_FORMAT,
        "created": created.isoformat(),
        "spektri_version": __version__,
        "redaction": mode.value,
        "run": {
            "id": run.id,
            "started_at": run.started_at.isoformat(),
            "finished_at": run.finished_at.isoformat() if run.finished_at else None,
            "scope_sha256": run.scope_sha256,
        },
        "policy": {"version": run.policy_version, "sha256": run.policy_sha256},
        "files": hashes,
    }
    files["MANIFEST.json"] = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    _write_zip(output, files)
    audit_log(store).record(
        "report.export", run.id, format="zip", redaction=mode.value, output=str(output)
    )
    return ExportResult(output, hashes)


def _write_zip(path: Path, files: dict[str, bytes]) -> None:
    """Write the zip next to its destination, then move it into place: a failed export
    never leaves a half-written file that looks complete."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".spektri-export-", suffix=".zip", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as fh, zipfile.ZipFile(fh, "w", zipfile.ZIP_DEFLATED) as zf:
                for name, data in files.items():
                    zf.writestr(name, data)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise SpektriError(f"cannot write the export to {path}: {exc.strerror or exc}") from exc
