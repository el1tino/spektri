"""``spektri pack``: an assessment pack a client runs with a double-click.

The consultant prepares the scope (``spektri init``) and builds the pack. The client
unzips it and double-clicks ``Run Spektri.cmd`` (Windows) or ``Run Spektri.command``
(macOS). Spektri then scans, opens the report, and writes a results zip to send back
(``spektri export``). Everything Spektri stores stays in the pack folder, so deleting
the folder removes it all.

The pack holds the scope file byte for byte, so its hash, and any DNS proof published
for it, stay valid.
"""

from __future__ import annotations

import hashlib
import re
import stat
import sys
import tempfile
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from spektri import __version__
from spektri.core.errors import SpektriError
from spektri.core.redact import RedactionMode
from spektri.core.scope import (
    EndpointSpec,
    ScopeFile,
    ScopeGuard,
    host_port,
    load_scope,
    parse_endpoint,
    preferred_records,
    proof_names,
    scope_signer,
)
from spektri.core.textio import file_present, read_text
from spektri.report.context import plural

PACK_FILE = "spektri-pack.yaml"
PACK_FORMAT = "spektri-pack/1"
PROGRAM_DIR = "spektri"
PROGRAM_NAMES = ("spektri.exe", "spektri")
# What a release folder holds besides the program; anything else in it (scope files,
# reports, other clients' packs) stays out of the pack.
PROGRAM_EXTRAS = ("_internal", "LICENSE", "README.txt")
EXPIRY_WARNING_DAYS = 7

RUN_CMD = r"""@echo off
rem Spektri assessment pack. Double-click this file to run the check.
setlocal
pushd "%~dp0"
set "SPEKTRI_HOME=%~dp0data"
set "SPEKTRI_PAUSE=1"
set "rc=0"
if exist "spektri\spektri.exe" goto bundled
where spektri >nul 2>nul
if errorlevel 1 goto missing
spektri start
set "rc=%errorlevel%"
goto done
:bundled
"spektri\spektri.exe" start
set "rc=%errorlevel%"
goto done
:missing
echo Spektri is not installed, and this pack does not include the program.
echo Ask the person who sent you the pack for a copy that includes it.
pause
set "rc=2"
:done
popd
exit /b %rc%
"""

RUN_COMMAND = """#!/bin/sh
# Spektri assessment pack. Double-click this file (macOS) or run it in a terminal.
cd "$(dirname "$0")" || exit 2
SPEKTRI_HOME="$PWD/data"
SPEKTRI_PAUSE=1
export SPEKTRI_HOME SPEKTRI_PAUSE
if [ -x ./spektri/spektri ]; then exec ./spektri/spektri start; fi
if command -v spektri >/dev/null 2>&1; then exec spektri start; fi
echo "Spektri is not installed, and this pack does not include the program."
echo "Ask the person who sent you the pack for a copy that includes it."
printf "Press Enter to close. "
read -r _
exit 2
"""


class PackInfo(BaseModel):
    """``spektri-pack.yaml``: who prepared the pack and how results go back."""

    model_config = ConfigDict(extra="forbid")
    format: Literal["spektri-pack/1"] = "spektri-pack/1"
    client: str = Field(min_length=1, max_length=200)
    consultant: str = Field(min_length=1, max_length=200)
    created: date
    spektri_version: str
    scope_sha256: str
    profiles: list[str] = Field(default_factory=list)
    redaction: RedactionMode = RedactionMode.SHARE


def load_pack(directory: Path) -> PackInfo | None:
    path = directory / PACK_FILE
    if not file_present(path):
        return None
    try:
        return PackInfo.model_validate(yaml.safe_load(read_text(path)))
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise SpektriError(f"{path} is damaged ({exc}); ask for a new assessment pack") from exc


@dataclass
class Program:
    """A Spektri release to put in the pack under ``spektri/``: files from a release
    folder (``paths``) or from a release zip (``members`` of ``archive``)."""

    executable: str  # spektri.exe or spektri
    sha256: str
    paths: list[tuple[str, Path]] = field(default_factory=list)
    archive: Path | None = None
    members: list[tuple[str, zipfile.ZipInfo]] = field(default_factory=list)


@dataclass(frozen=True)
class PackResult:
    """The pack written, and the DNS records the client must publish (if any)."""

    path: Path
    endpoints: int
    proof_names: list[str]
    program: str | None
    warnings: list[str]
    signed: bool = False
    records: list[str] = field(default_factory=list)


def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-")[:60] or "client"


def _safe_member(name: str) -> PurePosixPath | None:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
        return None
    return path


def bundled_program() -> Path | None:
    """The folder of the running Spektri program, when it runs as a release build."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return None


def find_program(source: Path) -> Program:
    """A release folder (with spektri.exe or spektri in it) or a release zip."""
    if source.is_dir():
        for name in PROGRAM_NAMES:
            exe = source / name
            if exe.is_file():
                paths = [
                    (p.relative_to(source).as_posix(), p)
                    for p in sorted(source.rglob("*"))
                    if p.is_file() and p.relative_to(source).parts[0] in (name, *PROGRAM_EXTRAS)
                ]
                digest = hashlib.sha256(exe.read_bytes()).hexdigest()
                return Program(name, digest, paths=paths)
        raise SpektriError(f"{source} holds no spektri.exe or spektri program")
    if source.is_file() and zipfile.is_zipfile(source):
        with zipfile.ZipFile(source) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            for info in infos:
                if _safe_member(info.filename) is None:
                    raise SpektriError(f"{source} has an unsafe file name: {info.filename!r}")
            for name in PROGRAM_NAMES:
                # The program sits at the top of the zip or in one folder below it.
                exes = [
                    i
                    for i in infos
                    if PurePosixPath(i.filename).name == name
                    and len(PurePosixPath(i.filename).parts) <= 2
                ]
                if exes:
                    root = PurePosixPath(exes[0].filename).parent
                    members = [
                        (PurePosixPath(i.filename).relative_to(root).as_posix(), i)
                        for i in infos
                        if PurePosixPath(i.filename).is_relative_to(root)
                    ]
                    digest = hashlib.sha256(zf.read(exes[0])).hexdigest()
                    return Program(name, digest, archive=source, members=members)
        raise SpektriError(f"{source} holds no spektri.exe or spektri program")
    raise SpektriError(f"{source} is neither a Spektri release folder nor a release zip")


def _scope_checks(scope: ScopeFile, today: date, path: Path) -> tuple[int, list[str]]:
    if scope.valid_until < today:
        raise SpektriError(
            f"the scope expired on {scope.valid_until}; renew it first: "
            f"spektri scope renew --scope {path}"
        )
    warnings: list[str] = []
    if (scope.valid_until - today).days < EXPIRY_WARNING_DAYS:
        warnings.append(
            f"the scope expires on {scope.valid_until}; the client must run the pack by then"
        )
    guard = ScopeGuard(scope, today=max(today, scope.valid_from))
    return len(guard.planned_targets()), warnings


def build_pack(
    source: Path,
    *,
    client: str,
    consultant: str,
    output: Path | None = None,
    program: Path | None = None,
    profiles: list[str] | None = None,
    redaction: RedactionMode = RedactionMode.SHARE,
    today: date | None = None,
) -> PackResult:
    today = today or date.today()
    scope_path = source / "scope.yaml"
    if not file_present(scope_path):
        raise SpektriError(f"{scope_path} not found; create it with: spektri init --dir {source}")
    scope = load_scope(scope_path)
    endpoints, warnings = _scope_checks(scope, today, scope_path)
    digest = scope.sha256()
    names = proof_names(scope)
    info = PackInfo(
        client=client.strip(),
        consultant=consultant.strip(),
        created=today,
        spektri_version=__version__,
        scope_sha256=digest,
        profiles=list(profiles or []),
        redaction=redaction,
    )
    prog = find_program(program) if program else None
    if prog is None:
        warnings.append(
            "the pack includes no program, so the client needs Spektri installed; "
            "add --program with a release zip to include it"
        )

    top = f"{slug(info.client)}-spektri"
    output = output or Path(f"{top}.zip")
    texts: dict[str, tuple[str, int]] = {
        "Run Spektri.cmd": (_crlf(RUN_CMD), 0o644),
        "Run Spektri.command": (RUN_COMMAND, 0o755),
        "README.txt": (_crlf(client_readme(info, scope, names)), 0o644),
        "NOTE-FOR-SECURITY-TEAM.txt": (
            _crlf(security_note(info, scope, endpoints, prog)),
            0o644,
        ),
        PACK_FILE: (yaml.safe_dump(info.model_dump(mode="json"), sort_keys=False), 0o644),
    }
    copies = [("scope.yaml", scope_path)]
    if file_present(source / "assets.yaml"):
        copies.append(("assets.yaml", source / "assets.yaml"))
    _write_pack(output, top, texts, copies, prog)
    signer, problem = scope_signer(scope)
    if problem:
        warnings.append(
            f"{problem}, so the client needs the hash DNS record; re-sign it with: "
            f"spektri scope sign --scope {scope_path}"
        )
    return PackResult(
        output,
        endpoints,
        names,
        prog.executable if prog else None,
        warnings,
        signed=bool(signer),
        records=preferred_records(scope),
    )


def _crlf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


def _entry(name: str, mode: int) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, datetime.now(UTC).timetuple()[:6])
    info.create_system = 3  # Unix: unzip and Archive Utility keep the permission bits
    info.external_attr = (stat.S_IFREG | mode) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    return info


def _program_entries(prog: Program) -> Iterator[tuple[str, bytes, int]]:
    for rel, path in prog.paths:
        mode = 0o755 if path.stat().st_mode & stat.S_IXUSR else 0o644
        yield rel, path.read_bytes(), mode
    if prog.archive is None:
        return
    with zipfile.ZipFile(prog.archive) as zf:
        for rel, member in prog.members:
            mode = (member.external_attr >> 16) & 0o777
            if not mode:  # made on Windows: no permission bits
                mode = 0o755 if rel == prog.executable else 0o644
            yield rel, zf.read(member), mode


def _write_pack(
    output: Path,
    top: str,
    texts: dict[str, tuple[str, int]],
    copies: list[tuple[str, Path]],
    prog: Program | None,
) -> None:
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            prefix=".spektri-pack-", suffix=".zip", dir=output.parent, delete=False
        ) as fh:
            tmp = Path(fh.name)
        try:
            with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
                for name, (text, mode) in texts.items():
                    zf.writestr(_entry(f"{top}/{name}", mode), text.encode("utf-8"))
                for name, path in copies:
                    zf.writestr(_entry(f"{top}/{name}", 0o644), path.read_bytes())
                if prog is not None:
                    for rel, data, mode in _program_entries(prog):
                        zf.writestr(_entry(f"{top}/{PROGRAM_DIR}/{rel}", mode), data)
            tmp.replace(output)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise SpektriError(f"cannot write the pack to {output}: {exc.strerror or exc}") from exc


# --------------------------------------------------------------------------- texts
def _scope_lines(scope: ScopeFile) -> list[str]:
    t = scope.targets
    lines = [f"  Host:      {h}" for h in t.hosts]
    lines += [f"  Range:     {c}" for c in t.cidrs]
    if t.hosts or t.cidrs:
        lines.append(f"  Ports:     {', '.join(map(str, t.ports))} (on the hosts and ranges above)")
    for endpoint in t.endpoints:
        spec = endpoint if isinstance(endpoint, EndpointSpec) else parse_endpoint(endpoint)
        proto = f"{spec.protocol}://" if spec.protocol else ""
        lines.append(f"  Service:   {proto}{host_port(spec.host, spec.port)}")
    lines += [f"  Never:     {h}" for h in scope.exclude.hosts]
    lines += [f"  Never:     {c}" for c in scope.exclude.cidrs]
    return lines


def client_readme(info: PackInfo, scope: ScopeFile, names: list[str]) -> str:
    hidden = info.redaction is RedactionMode.SHARE
    dns = ""
    if names:
        records = "\n".join(f"     {record}" for record in preferred_records(scope))
        signer, _ = scope_signer(scope)
        lasting = (
            f"""
   The record names {info.consultant}'s Spektri key. You can leave it in
   place for later assessments by them; delete it to withdraw your approval.
"""
            if signer
            else ""
        )
        dns = f"""
   If any of these hosts can be reached from the internet, Spektri checks them only
   after the domain owner publishes this DNS record (it proves you approved the scan):

{records}
{lasting}
   Internal servers need no DNS record.
"""
    sent = (
        "It hides host names, IP addresses and people's names."
        if hidden
        else "It includes host names and IP addresses, but no people's names."
    )
    return f"""\
Spektri: post-quantum readiness check for {info.client}
{"=" * (41 + len(info.client))}

Prepared by {info.consultant} on {info.created}.

Spektri checks which encryption your servers offer and whether it will stay safe once
quantum computers can break today's encryption. It only starts a connection the way a
browser or SSH client does and hangs up: no logins, no passwords, no data taken.

1. Unzip the pack on a computer that can reach your servers, for example into
   Documents. On Windows: right-click the zip, choose "Extract All", then open the
   extracted folder. Do not run it from inside the zip.

2. Give NOTE-FOR-SECURITY-TEAM.txt to your IT security team before you start, so the
   check does not surprise them.
{dns}
3. Double-click "Run Spektri.cmd" (Windows) or "Run Spektri.command" (macOS).
   If Windows says "Windows protected your PC", click "More info", then "Run anyway".
   It shows what it will check and asks before it starts.

4. When it finishes, your report opens in your web browser, and Spektri saves a file
   named spektri-results-....zip in this folder. Send that file to
   {info.consultant}.
   {sent}

Your full report stays in the reports folder. Everything Spektri stored is in this
folder: delete the folder to remove it all.

The approved scope (scope.yaml) is valid from {scope.valid_from} to {scope.valid_until}.
Spektri refuses to scan outside those dates or anything not listed in it.
"""


def security_note(info: PackInfo, scope: ScopeFile, endpoints: int, prog: Program | None) -> str:
    if prog:
        exe = f"{PROGRAM_DIR}/{prog.executable}"
        program = f"Spektri {info.spektri_version}. SHA-256 of {exe}:\n  {prog.sha256}"
    else:
        program = f"Spektri {info.spektri_version} (installed separately)."
    return f"""\
Note for the IT security team
=============================

{info.client} is running Spektri, a read-only post-quantum readiness scanner, for an
assessment with {info.consultant}.

WHAT IT CONNECTS TO ({plural(endpoints, "service")} in total, from scope.yaml):
{chr(10).join(_scope_lines(scope))}

Nothing outside this list is contacted. Addresses marked "Never" are never probed.

WHEN: only between {scope.valid_from} and {scope.valid_until}. Spektri refuses to scan
outside these dates.

FROM: the computer where someone runs "Run Spektri". Its IP address is the source.

WHAT IT DOES:
  - TLS services (HTTPS and others): ordinary TLS handshakes, like a browser starting
    a connection, then it hangs up. About 5 short connections per service, never more
    than 12: one per group of encryption methods tested, one to read the certificate
    and two to check old TLS versions.
  - Mail and directory services (SMTP, IMAP, POP3, LDAP): it says hello in that
    protocol and asks to switch to encryption (STARTTLS), then the same as above.
  - SSH: one connection; it reads the list of methods the server sends before login,
    then disconnects.
  - At most 10 new connections per second in total, one at a time per server, and a
    5-second timeout.
  - One DNS TXT lookup per internet domain (_spektri-scope.<domain>) through the
    computer's normal DNS servers.

WHAT IT NEVER DOES: log in, send passwords, send or download data, run exploits, force
weaker encryption, read private keys, check for updates or send telemetry.

Intrusion detection may still notice several TLS handshakes per server, as with any TLS
scanning tool. Every connection is written to an audit log on the scanning computer, in
the pack's data folder.

APPROVED BY: {scope.approver}, ticket {scope.ticket}.

PROGRAM: {program}

Questions: {info.consultant}.
"""
