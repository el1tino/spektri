"""The ``spektri`` command line (spec 8.1).

Exit codes: 0 no findings at or above ``--fail-on``; 1 findings at or above it;
2 error; 3 scope violation (a target was refused, or the scope file is invalid).
"""

from __future__ import annotations

import os
import sys
from datetime import UTC, date, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from spektri import __version__
from spektri.cli import guided, wizard
from spektri.cli.common import (
    DEFAULT_ASSETS,
    DEFAULT_SCOPE,
    PRIORITY_STYLE,
    STATUS_STYLE,
    audit_log,
    cli_errors,
    console,
    default_if_exists,
    err,
    load_policy,
    open_store,
    print_policy_warnings,
    refuse_root,
    settings,
)
from spektri.cli.export import default_export_path, export_run
from spektri.cli.newclient import new_client as make_client_pack
from spektri.cli.pack import PackResult, build_pack, bundled_program, load_pack
from spektri.core.errors import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_SCOPE,
    EXIT_THRESHOLD,
    ScopeFileError,
    SpektriError,
)
from spektri.core.models import FindingStatus, RiskAcceptance, ScanRun
from spektri.core.paths import data_dir, db_path, installed_policy_dir
from spektri.core.ratelimit import RateLimits
from spektri.core.redact import RedactionMode, Redactor
from spektri.core.scope import (
    ScopeGuard,
    host_port,
    load_scope,
    parse_endpoint,
    preferred_records,
    proof_names,
    proof_record,
    scope_signer,
    scope_summary,
)
from spektri.core.scope_signing import (
    load_or_create_signing_key,
    renew_scope,
    sign_scope,
    signing_key_path,
    write_scope,
)
from spektri.core.store import Store
from spektri.core.textio import file_present, read_csv
from spektri.policy.loader import import_bundle, load_file
from spektri.report.context import ReportInputs, build_context, plural
from spektri.report.render import render_html, render_json, write_report
from spektri.runner import ScanOptions, ScanOutcome, run_network_scan

# `spektri --help` lists commands in the order people use them, not the source order.
COMMAND_ORDER = (
    "start", "init", "scan", "check", "report", "plan", "export", "accept",
    "new-client", "pack", "scope", "policy", "assets", "audit", "purge", "where", "version",
)  # fmt: skip


class OrderedGroup(typer.core.TyperGroup):
    def list_commands(self, ctx: Any) -> list[str]:  # Any: typer bundles its own click
        names = super().list_commands(ctx)
        rank = {name: i for i, name in enumerate(COMMAND_ORDER)}
        return sorted(names, key=lambda name: rank.get(name, len(rank)))


app = typer.Typer(
    name="spektri",
    cls=OrderedGroup,
    help="See your cryptography's spectrum, without touching it. "
    "A local, read-only post-quantum readiness scanner.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
    rich_markup_mode=None,
)
scan_app = typer.Typer(help="Scan in-scope targets.", no_args_is_help=True)
policy_app = typer.Typer(
    help="Inspect, verify and import signed policy bundles.", no_args_is_help=True
)
assets_app = typer.Typer(
    help="Asset context: owners, criticality, data shelf life.", no_args_is_help=True
)
audit_app = typer.Typer(help="The tamper-evident audit log.", no_args_is_help=True)
scope_app = typer.Typer(help="Scope files and their DNS proof.", no_args_is_help=True)
app.add_typer(scan_app, name="scan")
app.add_typer(policy_app, name="policy")
app.add_typer(assets_app, name="assets")
app.add_typer(audit_app, name="audit")
app.add_typer(scope_app, name="scope")


class FailOn(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"
    NONE = "none"


class ReportFormat(StrEnum):
    HTML = "html"
    JSON = "json"


class Audience(StrEnum):
    EXEC = "exec"
    TECH = "tech"


# --------------------------------------------------------------------------- options
ScopeOpt = Annotated[Path, typer.Option("--scope", "-s", help="Scope file approving the targets.")]
ProfileOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--profile", "-p", help="Policy profile(s) to apply on top of the default eu-baseline."
    ),
]
AssetsOpt = Annotated[
    Path | None, typer.Option("--assets", help="Asset context file (default: ./assets.yaml).")
]
LocalOpt = Annotated[
    Path | None,
    typer.Option(
        "--policy-local",
        help="Local policy overrides (stricter only; default ./policy.local.yaml).",
    ),
]
DeepOpt = Annotated[
    bool, typer.Option("--deep", help="Also enumerate classical TLS groups (more connections).")
]
RateOpt = Annotated[float, typer.Option("--rate", help="New connections per second (default 10).")]
PerHostOpt = Annotated[
    int, typer.Option("--per-host", help="Concurrent connections per host (default 1).")
]
TimeoutOpt = Annotated[
    float, typer.Option("--timeout", help="Seconds per network operation (default 5).")
]
LoadOpt = Annotated[
    bool,
    typer.Option(
        "--i-accept-load", help="Allow raising --rate or --per-host above the safe defaults."
    ),
]
LargeOpt = Annotated[
    bool, typer.Option("--confirm-large-scope", help="Allow a scope larger than a /16.")
]
FailOpt = Annotated[
    FailOn,
    typer.Option("--fail-on", help="Exit 1 if an open finding is at or above this priority."),
]
ReportOpt = Annotated[
    Path | None, typer.Option("--report", "-o", help="Write an HTML report here.")
]
JsonOpt = Annotated[Path | None, typer.Option("--json", help="Write a JSON report here.")]
AsOfOpt = Annotated[
    str | None, typer.Option("--as-of", hidden=True, help="Score as of this date (YYYY-MM-DD).")
]
RunOpt = Annotated[
    str | None, typer.Option("--run", help="Run id or prefix (default: the latest run).")
]


@app.callback()
def _root(
    allow_root: Annotated[
        bool, typer.Option("--allow-root", help="Run even as root (not recommended).")
    ] = False,
    home: Annotated[
        Path | None,
        typer.Option(
            "--home",
            envvar="SPEKTRI_HOME",
            help="Data directory (default: ~/.local/share/spektri).",
        ),
    ] = None,
) -> None:
    refuse_root(allow_root)
    if home is not None:
        os.environ["SPEKTRI_HOME"] = str(home)


@app.command()
@cli_errors
def version() -> None:
    """Show the Spektri and policy versions."""
    console.print(f"spektri {__version__}")
    try:
        loaded, _ = load_policy()
        console.print(f"policy {loaded.version} ({loaded.origin})")
    except SpektriError as exc:
        console.print(f"policy: unavailable ({exc})")


# --------------------------------------------------------------------------- scanning
def _limits(rate: float, per_host: int, timeout: float) -> RateLimits:
    return RateLimits(rate=rate, per_host=per_host, timeout=timeout)


def _as_of(value: str | None) -> date | None:
    if value is None:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise SpektriError(f"--as-of must be YYYY-MM-DD, not {value!r}") from exc


def _threshold_hit(outcome: ScanOutcome, fail_on: FailOn) -> bool:
    if fail_on is FailOn.NONE:
        return False
    limit = int(fail_on.value[1])
    return any(
        f.status is FindingStatus.OPEN and int(f.priority.value[1]) <= limit
        for f in outcome.findings
    )


def _print_outcome(outcome: ScanOutcome) -> None:
    counts = outcome.counts
    ok = sum(1 for c in outcome.coverage if c.status == "ok")
    failed = [c for c in outcome.coverage if c.status not in ("ok", "refused")]
    console.print(
        f"\n[bold]Readiness {outcome.readiness.percent:.0f}%[/]  "
        + "  ".join(f"[{PRIORITY_STYLE[p]}]{p} {n}[/]" for p, n in counts.items())
        + f"   endpoints {ok} scanned, {len(failed)} unreachable, {len(outcome.refused)} refused"
        f"   connections {outcome.connections}",
        markup=True,
    )
    open_findings = [f for f in outcome.findings if f.status is FindingStatus.OPEN]
    if open_findings:
        table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
        for col in ("Prio", "Score", "Location", "Finding", "Observed", "Deadline"):
            table.add_column(col)
        for f in open_findings[:15]:
            table.add_row(
                Text(f.priority.value, style=PRIORITY_STYLE[f.priority.value]),
                str(f.score),
                f.location,
                f.title,
                f.observed_value,
                f.deadline.isoformat() if f.deadline else "",
            )
        console.print(table)
        if len(open_findings) > 15:
            console.print(f"... and {len(open_findings) - 15} more (see the report)")
    for target, reason in outcome.refused:
        err.print(
            f"[red]refused[/] {escape(target)}: {escape(reason)}", markup=True, soft_wrap=True
        )
    for c in failed:
        err.print(
            f"[yellow]{escape(c.status)}[/] {escape(c.location)} ({escape(c.collector)}): "
            f"{escape(c.detail)}",
            markup=True,
            soft_wrap=True,
        )


def _write_reports(
    store: Store,
    run: ScanRun,
    html: Path | None,
    json_path: Path | None,
    profiles: list[str] | None,
    local: Path | None,
) -> None:
    if not html and not json_path:
        return
    loaded, effective = load_policy(profiles or run.profiles, local)
    ctx = build_context(
        ReportInputs.from_store(store, run),
        loaded,
        effective,
        Redactor(RedactionMode.STANDARD),
        "tech",
    )
    if html:
        write_report(render_html(ctx), html)
        console.print(f"HTML report: {html}")
    if json_path:
        write_report(render_json(ctx), json_path)
        console.print(f"JSON report: {json_path}")


def _do_scan(
    scope_path: Path,
    targets: list[str],
    *,
    profiles: list[str] | None,
    assets: Path | None,
    local: Path | None,
    deep: bool,
    limits: RateLimits,
    accept_load: bool,
    confirm_large: bool,
    fail_on: FailOn,
    report: Path | None,
    json_path: Path | None,
    as_of: date | None,
) -> int:
    scope = load_scope(scope_path)
    guard = ScopeGuard(scope, today=as_of, confirm_large_scope=confirm_large)
    specs = [parse_endpoint(t) for t in targets] if targets else guard.planned_targets()
    if not specs:
        raise SpektriError(f"{scope_path} lists no targets")
    loaded, effective = load_policy(profiles, local)
    print_policy_warnings(loaded)
    cfg = settings()
    options = ScanOptions(
        limits=limits,
        accept_load=accept_load,
        deep=deep,
        profiles=effective.profile_ids,
        assets_path=default_if_exists(assets, DEFAULT_ASSETS),
        allow_third_party=cfg.plugins.allow_third_party,
        keep_runs=cfg.keep_runs,
        as_of=as_of,
    )
    console.print(
        f"Scanning {plural(len(specs), 'target')} under scope '{scope.name}' "
        f"(sha256 {guard.scope_sha256[:16]}...), policy {loaded.version}"
    )
    with open_store() as store:
        outcome = run_network_scan(
            store, guard, specs, loaded, effective, options, audit_log(store)
        )
        _print_outcome(outcome)
        try:
            _write_reports(store, outcome.run, report, json_path, profiles, local)
        except SpektriError as exc:
            run_id = outcome.run.id
            raise SpektriError(
                f"{exc}\nThe scan itself is saved as run {run_id}; write the report again "
                f"with: spektri report --run {run_id[:8]} -o <file>"
            ) from exc
    console.print(f"Run {outcome.run.id}")
    if outcome.refused:
        return EXIT_SCOPE
    if outcome.coverage and not any(c.status == "ok" for c in outcome.coverage):
        err.print("[bold red]error:[/] no target could be scanned", markup=True)
        return EXIT_ERROR
    return EXIT_THRESHOLD if _threshold_hit(outcome, fail_on) else EXIT_OK


@scan_app.command("network", short_help="Probe the TLS, STARTTLS and SSH endpoints in scope.")
@cli_errors
def scan_network(
    scope: ScopeOpt = DEFAULT_SCOPE,
    target: Annotated[
        list[str] | None,
        typer.Option("--target", "-t", help="Scan only these targets (each must be in scope)."),
    ] = None,
    profile: ProfileOpt = None,
    assets: AssetsOpt = None,
    policy_local: LocalOpt = None,
    deep: DeepOpt = False,
    rate: RateOpt = 10.0,
    per_host: PerHostOpt = 1,
    timeout: TimeoutOpt = 5.0,
    i_accept_load: LoadOpt = False,
    confirm_large_scope: LargeOpt = False,
    fail_on: FailOpt = FailOn.NONE,
    report: ReportOpt = None,
    json_out: JsonOpt = None,
    as_of: AsOfOpt = None,
) -> None:
    """Probe TLS, STARTTLS and SSH endpoints in the scope file (handshake only)."""
    code = _do_scan(
        scope,
        target or [],
        profiles=profile,
        assets=assets,
        local=policy_local,
        deep=deep,
        limits=_limits(rate, per_host, timeout),
        accept_load=i_accept_load,
        confirm_large=confirm_large_scope,
        fail_on=fail_on,
        report=report,
        json_path=json_out,
        as_of=_as_of(as_of),
    )
    raise typer.Exit(code)


@app.command()
@cli_errors
def check(
    target: Annotated[
        str, typer.Argument(help="HOST[:PORT] or proto://HOST:PORT; must be in scope.")
    ],
    scope: ScopeOpt = DEFAULT_SCOPE,
    profile: ProfileOpt = None,
    assets: AssetsOpt = None,
    policy_local: LocalOpt = None,
    deep: DeepOpt = False,
    timeout: TimeoutOpt = 5.0,
    fail_on: FailOpt = FailOn.NONE,
    report: ReportOpt = None,
    json_out: JsonOpt = None,
    as_of: AsOfOpt = None,
) -> None:
    """Check one endpoint, for example after a fix."""
    code = _do_scan(
        scope,
        [target],
        profiles=profile,
        assets=assets,
        local=policy_local,
        deep=deep,
        limits=_limits(10.0, 1, timeout),
        accept_load=False,
        confirm_large=False,
        fail_on=fail_on,
        report=report,
        json_path=json_out,
        as_of=_as_of(as_of),
    )
    raise typer.Exit(code)


# --------------------------------------------------------------------------- reports
def _run_or_fail(store: Store, run_id: str | None) -> ScanRun:
    run = store.get_run(run_id)
    if run is None:
        raise SpektriError(
            "no finished scan run found"
            + (f" matching {run_id!r}" if run_id else "")
            + "; run 'spektri scan network' first"
        )
    return run


@app.command()
@cli_errors
def report(
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Output file (default: stdout).")
    ] = None,
    fmt: Annotated[ReportFormat, typer.Option("--format", "-f")] = ReportFormat.HTML,
    audience: Annotated[
        Audience, typer.Option("--audience", help="exec: summary only; tech: everything.")
    ] = Audience.TECH,
    redact: Annotated[
        RedactionMode,
        typer.Option(
            "--redact",
            help="share: pseudonymise hosts, IPs and names before sending the report out.",
        ),
    ] = RedactionMode.STANDARD,
    run: RunOpt = None,
    profile: ProfileOpt = None,
    policy_local: LocalOpt = None,
) -> None:
    """Render a report for a stored run."""
    with open_store() as store:
        scan_run = _run_or_fail(store, run)
        loaded, effective = load_policy(profile or scan_run.profiles, policy_local)
        ctx = build_context(
            ReportInputs.from_store(store, scan_run),
            loaded,
            effective,
            Redactor.for_mode(redact),
            audience.value,
        )
        audit_log(store).record(
            "report.export",
            scan_run.id,
            format=fmt.value,
            audience=audience.value,
            redaction=redact.value,
            output=str(output) if output else "stdout",
        )
    text = render_html(ctx) if fmt is ReportFormat.HTML else render_json(ctx)
    if output:
        write_report(text, output)
        err.print(f"wrote {output}")
    else:
        typer.echo(text, nl=False)


@app.command(short_help="Zip a run's reports to send out (host names hidden).")
@cli_errors
def export(
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Zip to write (default: spektri-results-DATE-RUN.zip)"),
    ] = None,
    redact: Annotated[
        RedactionMode,
        typer.Option(
            "--redact",
            help="share (default): hide host names, IPs and people's names; "
            "standard: keep host names and IPs.",
        ),
    ] = RedactionMode.SHARE,
    run: RunOpt = None,
    profile: ProfileOpt = None,
    policy_local: LocalOpt = None,
) -> None:
    """Zip a run's reports to send to someone (host names hidden by default)."""
    with open_store() as store:
        scan_run = _run_or_fail(store, run)
        result = export_run(
            store,
            scan_run,
            output or default_export_path(scan_run),
            redact,
            profile,
            policy_local,
        )
    console.print(f"wrote {result.path}")
    if redact is RedactionMode.SHARE:
        console.print("Host names, IP addresses and people's names are replaced by pseudonyms.")


@app.command()
@cli_errors
def plan(run: RunOpt = None, profile: ProfileOpt = None) -> None:
    """Show the migration plan: actions grouped into waves."""
    with open_store() as store:
        scan_run = _run_or_fail(store, run)
        loaded, effective = load_policy(profile or scan_run.profiles)
        ctx = build_context(
            ReportInputs.from_store(store, scan_run), loaded, effective, Redactor(), "tech"
        )
    for wave in ctx["waves"]:
        console.print(
            f"\n[bold]Wave {wave['wave']}: {escape(wave['title'])}[/] ({escape(wave['when'])}, "
            f"{plural(wave['findings'], 'open finding')})",
            markup=True,
        )
        if not wave["actions"]:
            console.print("  nothing to do")
        for action in wave["actions"]:
            style = PRIORITY_STYLE[action["top_priority"]]
            where = ", ".join(action["locations"][:4])
            more = f" +{len(action['locations']) - 4}" if len(action["locations"]) > 4 else ""
            console.print(
                f"  [{style}]{action['top_priority']}[/] {escape(action['action'])} "
                f"({action['count']}): {escape(where)}{more}",
                markup=True,
            )


@app.command()
@cli_errors
def accept(
    finding: Annotated[str, typer.Argument(help="Finding key or id (a unique prefix is enough).")],
    reason: Annotated[str, typer.Option("--reason", help="Why the risk is accepted.")],
    until: Annotated[
        str, typer.Option("--until", help="Expiry date YYYY-MM-DD (at most one year).")
    ],
    owner: Annotated[str, typer.Option("--owner", help="Who accepts the risk.")],
) -> None:
    """Record a time-limited risk acceptance for a finding."""
    try:
        until_date = date.fromisoformat(until)
    except ValueError as exc:
        raise SpektriError(f"--until must be YYYY-MM-DD, not {until!r}") from exc
    today = datetime.now(UTC).date()
    if until_date <= today:
        raise SpektriError("--until must be in the future")
    if (until_date - today).days > 366:
        raise SpektriError("a risk acceptance may last at most one year; renew it when it expires")
    if not reason.strip() or not owner.strip():
        raise SpektriError("--reason and --owner must not be empty")
    with open_store() as store:
        found = store.find_finding(finding)
        if found is None:
            raise SpektriError(f"no finding matches {finding!r}")
        store.accept(found.key, RiskAcceptance(owner=owner, reason=reason, until=until_date))
        audit_log(store).record(
            "risk.accept",
            found.key,
            owner=owner,
            reason=reason,
            until=until_date.isoformat(),
            rule=found.rule_id,
        )
    console.print(
        f"Accepted {found.key} ({found.title} at {found.location}) until {until_date}. "
        "It stays in reports as 'accepted' and is re-opened when the date passes."
    )


@app.command()
@cli_errors
def purge(
    all_runs: Annotated[
        bool, typer.Option("--all", help="Delete every run and risk acceptance.")
    ] = False,
    keep: Annotated[int | None, typer.Option("--keep", help="Keep only the newest N runs.")] = None,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
) -> None:
    """Delete stored scan data (the audit log records the purge)."""
    if all_runs == (keep is not None):
        raise SpektriError("give exactly one of --all or --keep N")
    with open_store() as store:
        if all_runs:
            if not yes and not typer.confirm("Delete all stored runs and acceptances?"):
                raise typer.Exit(EXIT_OK)
            count = len(store.list_runs())
            store.purge_all()
            audit_log(store).record("purge", "all", runs=count)
            console.print(f"Deleted {count} run(s). The audit log was kept.")
        else:
            assert keep is not None
            if keep < 1:
                raise SpektriError("--keep must be at least 1")
            removed = store.apply_retention(keep)
            audit_log(store).record("purge", "runs", removed=removed, keep=keep)
            console.print(f"Deleted {removed} run(s); kept the newest {keep}.")


@app.command(short_help="Set up a scope and asset file in a few questions.")
@cli_errors
def init(
    directory: Annotated[
        Path, typer.Option("--dir", help="Where to write scope.yaml and assets.yaml.")
    ] = Path(),
    profile: ProfileOpt = None,
    target: Annotated[
        list[str] | None,
        typer.Option("--target", "-t", help="Host, IP, CIDR or HOST:PORT to put in scope."),
    ] = None,
    targets_csv: Annotated[
        Path | None,
        typer.Option(
            "--targets-csv", help="CSV with a 'target' column (and optional owner, criticality)."
        ),
    ] = None,
    port: Annotated[
        list[int] | None, typer.Option("--port", help="Ports for hosts and CIDRs (default 443).")
    ] = None,
    approver: Annotated[
        str | None, typer.Option("--approver", help="Who approved this scan.")
    ] = None,
    ticket: Annotated[
        str | None, typer.Option("--ticket", help="Change or approval ticket.")
    ] = None,
    validity_days: Annotated[
        int, typer.Option("--validity-days", help="Scope validity (default 30 days).")
    ] = 30,
    shelf_life: Annotated[
        int | None,
        typer.Option(
            "--shelf-life",
            help="How long your data must stay confidential, in years (2, 7, 10 or 25).",
        ),
    ] = None,
    ot_exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--ot-exclude",
            help="OT/ICS addresses never to probe (added to the scope's exclude list).",
        ),
    ] = None,
    scan: Annotated[
        bool | None, typer.Option("--scan/--no-scan", help="Run a first scan afterwards.")
    ] = None,
    non_interactive: Annotated[
        bool, typer.Option("--non-interactive", "-y", help="Never prompt.")
    ] = False,
    force: Annotated[bool, typer.Option("--force", help="Overwrite existing files.")] = False,
) -> None:
    """Set up Spektri in a few questions: profiles, targets, approval, data shelf life."""
    answers = wizard.collect_answers(
        profiles=profile,
        targets=target,
        targets_csv=targets_csv,
        ports=port,
        approver=approver,
        ticket=ticket,
        validity_days=validity_days,
        shelf_life=shelf_life,
        ot_exclude=ot_exclude,
        scan=scan,
        interactive=not non_interactive,
    )
    written = wizard.write_files(answers, directory, force=force)
    for path in written:
        console.print(f"wrote {path}")
    wizard.print_next_steps(answers, directory)
    if answers.scan:
        report_path = directory / "spektri-report.html"
        code = _do_scan(
            directory / "scope.yaml",
            [],
            profiles=answers.profiles,
            assets=directory / "assets.yaml",
            local=None,
            deep=False,
            limits=RateLimits(),
            accept_load=False,
            confirm_large=False,
            fail_on=FailOn.NONE,
            report=report_path,
            json_path=None,
            as_of=None,
        )
        raise typer.Exit(code)


# --------------------------------------------------------------------------- guided
@app.command(short_help="Guided mode: set up, scan and open the report.")
def start(
    directory: Annotated[
        Path, typer.Option("--dir", help="Folder with scope.yaml (default: this folder).")
    ] = Path(),
) -> None:
    """Guided mode (what double-clicking Spektri does): set up, scan, open the report."""
    try:
        _start(directory)
    finally:
        guided.wait_before_closing()  # only when double-clicked, or SPEKTRI_PAUSE=1


@cli_errors
def _start(directory: Path) -> None:
    console.print(f"[bold]Spektri {__version__}[/]: post-quantum readiness check", markup=True)
    console.print(f"Folder: {directory.resolve()}  (all commands: spektri --help)")
    pack = load_pack(directory)
    if pack:
        console.print(f"Assessment for {pack.client}, prepared by {pack.consultant}.")
    profiles = pack.profiles if pack and pack.profiles else None
    scope_path = directory / "scope.yaml"
    if not file_present(scope_path):
        if pack:
            raise SpektriError(f"this pack has no scope.yaml; ask {pack.consultant} for a new one")
        console.print(
            "\nThere is no scope file in this folder yet. It lists what Spektri may check "
            "and who approved that. What would you like to do?\n"
            "  1  Set one up and check servers from this computer\n"
            "  2  Prepare an assessment pack for a client to run\n"
            "  3  Quit"
        )
        choice = _menu_choice(("1", "2", "3"))
        if choice == "3":
            raise typer.Exit(EXIT_OK)
        if choice == "2":
            console.print()
            folder, result = make_client_pack(directory)
            _print_pack(result, folder)
            raise typer.Exit(EXIT_OK)
        answers = wizard.collect_answers(
            profiles=None,
            targets=None,
            targets_csv=None,
            ports=None,
            approver=None,
            ticket=None,
            validity_days=30,
            shelf_life=None,
            ot_exclude=None,
            scan=False,
            interactive=True,
        )
        for path in wizard.write_files(answers, directory):
            console.print(f"wrote {path}")
        wizard.print_next_steps(answers, directory, show_command=False)
        profiles = answers.profiles

    scope = load_scope(scope_path)
    if pack and scope.sha256() != pack.scope_sha256:
        err.print(
            f"[yellow]warning:[/] scope.yaml was changed after {escape(pack.consultant)} "
            "prepared this pack.",
            markup=True,
        )
    try:
        guard = ScopeGuard(scope)
    except ScopeFileError as exc:
        fix = (
            f"ask {pack.consultant} for a renewed pack"
            if pack
            else f"delete {scope_path} and start again to set up a new scope"
        )
        raise ScopeFileError(f"{exc}\nTo continue, {fix}.") from exc
    specs = guard.planned_targets()
    if not specs:
        raise SpektriError(f"{scope_path} lists no targets")
    console.print(
        f"\nScope '{scope.name}': approved by {scope.approver} (ticket {scope.ticket}), "
        f"valid until {scope.valid_until}."
    )
    for spec in specs[:10]:
        proto = f"{spec.protocol}://" if spec.protocol else ""
        console.print(f"  {proto}{host_port(spec.host, spec.port)}")
    if len(specs) > 10:
        console.print(f"  ... and {len(specs) - 10} more")
    if not typer.confirm(f"\nCheck {plural(len(specs), 'service')} now?", default=True):
        raise typer.Exit(EXIT_OK)

    html = directory / "reports" / f"spektri-report-{datetime.now():%Y-%m-%d-%H%M%S}.html"
    assets = directory / "assets.yaml"
    local = directory / "policy.local.yaml"
    code = _do_scan(
        scope_path,
        [],
        profiles=profiles,
        assets=assets if file_present(assets) else None,
        local=local if file_present(local) else None,
        deep=False,
        limits=RateLimits(),
        accept_load=False,
        confirm_large=False,
        fail_on=FailOn.NONE,
        report=html,
        json_path=None,
        as_of=None,
    )
    if file_present(html) and guided.open_in_browser(html):
        console.print("\nThe report is open in your web browser.")
    with open_store() as store:
        run = store.get_run(None)
        if run is not None and pack:
            exported = export_run(store, run, default_export_path(run, directory), pack.redaction)
            console.print(f"\n[bold]Send this file to {escape(pack.consultant)}:[/]", markup=True)
            console.print(f"  {exported.path.resolve()}")
        elif run is not None:
            console.print(
                "\nTo send the results to someone with host names hidden, run: spektri export"
            )
    raise typer.Exit(code)


def _menu_choice(choices: tuple[str, ...]) -> str:
    while True:
        reply = str(typer.prompt("Choose", default=choices[0])).strip()
        if reply in choices:
            return reply
        console.print(f"Type {', '.join(choices[:-1])} or {choices[-1]}.")


def _print_pack(result: PackResult, folder: Path | None = None) -> None:
    console.print(f"\nwrote {result.path} ({plural(result.endpoints, 'service')} in scope)")
    if result.program:
        console.print(f"includes the program: spektri/{result.program}")
    for warning in result.warnings:
        err.print(f"[yellow]warning:[/] {escape(warning)}", markup=True, soft_wrap=True)
    if result.records:
        console.print(
            "\nIf any of these hosts are on the internet, the client publishes these DNS "
            "records before running the pack (they are in its README.txt too):"
        )
        for record in result.records:
            console.print(f"  {record}", soft_wrap=True)
        if result.signed:
            console.print(
                "They name your Spektri signing key, so they stay valid when you renew this "
                f"scope. Keep a backup of {signing_key_path()}."
            )
        else:
            console.print(
                "Tip: sign the scope (spektri scope sign) and the client's record will stay "
                "valid when you renew it."
            )
    if folder is not None:
        console.print(f"\nKeep the folder {folder}. To renew this client's scope later, run:")
        console.print(f"  spektri scope renew --scope {folder / 'scope.yaml'}", soft_wrap=True)
        console.print(f"  spektri pack --dir {folder}", soft_wrap=True)
    console.print(
        "\nShare the zip through a file-sharing link: e-mail filters often block zips that "
        "contain programs."
    )


ClientOpt = Annotated[
    str | None,
    typer.Option("--client", help="The client organisation's name (default: the scope's name)."),
]
ConsultantOpt = Annotated[
    str | None,
    typer.Option(
        "--consultant",
        help="Who prepared the pack and receives the results, e.g. 'Name <email>' "
        "(default: the name spektri new-client remembered).",
    ),
]
PackRedactOpt = Annotated[
    RedactionMode,
    typer.Option(
        "--redact",
        help="What the client sends back. share (default): host names and IPs hidden; "
        "standard: included.",
    ),
]


@app.command(short_help="Build an assessment pack from a folder with a scope.")
@cli_errors
def pack(
    client: ClientOpt = None,
    consultant: ConsultantOpt = None,
    directory: Annotated[
        Path,
        typer.Option("--dir", help="Folder with scope.yaml and assets.yaml (default: here)."),
    ] = Path(),
    program: Annotated[
        Path | None,
        typer.Option("--program", help="Spektri release zip or folder to include."),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Zip to write (default: <client>-spektri.zip)."),
    ] = None,
    redact: PackRedactOpt = RedactionMode.SHARE,
    profile: ProfileOpt = None,
) -> None:
    """Build an assessment pack: the client double-clicks it and sends the results back."""
    current = settings()
    profiles = profile or current.policy.profiles
    load_policy(profiles)  # unknown profiles fail here, not on the client's computer
    scope_path = directory / "scope.yaml"
    if not client and file_present(scope_path):
        client = load_scope(scope_path).name
    consultant = consultant or current.consultant
    if not consultant:
        raise SpektriError("--consultant is required, e.g. --consultant 'Name <email>'")
    result = build_pack(
        directory,
        client=client or directory.resolve().name,
        consultant=consultant,
        output=output,
        program=program or bundled_program(),
        profiles=profiles,
        redaction=redact,
    )
    _print_pack(result)


@app.command("new-client", short_help="Prepare a client's scope and assessment pack.")
@cli_errors
def new_client(
    client: ClientOpt = None,
    consultant: ConsultantOpt = None,
    directory: Annotated[
        Path,
        typer.Option("--dir", help="Where to create the client's folder and pack (default: here)."),
    ] = Path(),
    profile: ProfileOpt = None,
    target: Annotated[
        list[str] | None,
        typer.Option("--target", "-t", help="Host, IP, CIDR or HOST:PORT to put in scope."),
    ] = None,
    targets_csv: Annotated[
        Path | None,
        typer.Option(
            "--targets-csv", help="CSV with a 'target' column (and optional owner, criticality)."
        ),
    ] = None,
    port: Annotated[
        list[int] | None, typer.Option("--port", help="Ports for hosts and CIDRs (default 443).")
    ] = None,
    approver: Annotated[
        str | None, typer.Option("--approver", help="Who at the client approved the scan.")
    ] = None,
    ticket: Annotated[
        str | None, typer.Option("--ticket", help="Engagement, change or approval reference.")
    ] = None,
    validity_days: Annotated[
        int, typer.Option("--validity-days", help="How long the client may run it (30 days).")
    ] = 30,
    shelf_life: Annotated[
        int | None,
        typer.Option(
            "--shelf-life",
            help="How long the client's data must stay confidential, in years (2, 7, 10, 25).",
        ),
    ] = None,
    ot_exclude: Annotated[
        list[str] | None,
        typer.Option("--ot-exclude", help="OT/ICS addresses never to probe."),
    ] = None,
    program: Annotated[
        Path | None,
        typer.Option(
            "--program",
            help="Spektri release zip or folder to include (default: this program, when it "
            "is a release build).",
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Zip to write (default: <client>-spektri.zip)."),
    ] = None,
    redact: PackRedactOpt = RedactionMode.SHARE,
    non_interactive: Annotated[
        bool, typer.Option("--non-interactive", "-y", help="Never prompt.")
    ] = False,
    force: Annotated[
        bool, typer.Option("--force", help="Overwrite the client's existing folder.")
    ] = False,
) -> None:
    """Prepare a client's assessment in one step: a signed scope and a pack to send them."""
    folder, result = make_client_pack(
        directory,
        client=client,
        consultant=consultant,
        profiles=profile,
        targets=target,
        targets_csv=targets_csv,
        ports=port,
        approver=approver,
        ticket=ticket,
        validity_days=validity_days,
        shelf_life=shelf_life,
        ot_exclude=ot_exclude,
        program=program,
        redaction=redact,
        output=output,
        force=force,
        interactive=not non_interactive,
    )
    _print_pack(result, folder)


# --------------------------------------------------------------------------- policy
@policy_app.command("show")
@cli_errors
def policy_show(profile: ProfileOpt = None) -> None:
    """Show the active policy, its signers and profiles."""
    loaded, effective = load_policy(profile)
    bundle = loaded.bundle
    fields = loaded.verification.comment_fields()
    console.print(f"[bold]{escape(bundle.title)}[/]", markup=True)
    console.print(f"version     {loaded.version}  ({loaded.origin})")
    console.print(
        f"issued      {bundle.issued_at:%Y-%m-%d}   expires {bundle.expires_at:%Y-%m-%d}"
        + ("  [red]EXPIRED[/]" if loaded.expired else ""),
        markup=True,
    )
    console.print(f"sha256      {loaded.sha256}")
    console.print(
        f"signed by   {', '.join(loaded.verification.signers)}"
        f"  (timestamp {fields.get('timestamp', '?')})"
    )
    console.print(
        f"contents    {len(bundle.algorithms)} algorithms, {len(bundle.rules)} rules, "
        f"{len(bundle.deadlines)} deadlines, {len(bundle.sources)} sources"
    )
    console.print(
        f"threat year {effective.planning_threat_year}"
        + (" (precautionary planning assumption)" if effective.precautionary else "")
    )
    console.print("\nprofiles:")
    for p in bundle.profiles:
        mark = "*" if p.id in effective.profile_ids else " "
        console.print(f" {mark} {p.id:<24} {p.title}")
    print_policy_warnings(loaded)


@policy_app.command("verify")
@cli_errors
def policy_verify(
    bundle: Annotated[
        Path | None, typer.Argument(help="Bundle to verify (default: the active one).")
    ] = None,
) -> None:
    """Check both signatures (Ed25519 and ML-DSA-65) of a policy bundle."""
    loaded = load_file(bundle) if bundle else load_policy()[0]
    console.print(f"OK  {loaded.version}  sha256 {loaded.sha256}")
    console.print(f"    signers: {', '.join(loaded.verification.signers)}")
    console.print(f"    trusted comment: {loaded.verification.trusted_comment}")
    print_policy_warnings(loaded)


@policy_app.command("explain", short_help="Explain a rule or algorithm, with its deadlines.")
@cli_errors
def policy_explain(
    item: Annotated[str, typer.Argument(help="A rule id (SPK-...) or an algorithm id.")],
    profile: ProfileOpt = None,
) -> None:
    """Explain a rule or algorithm: what it matches, why, deadlines and sources."""
    _, effective = load_policy(profile)
    bundle = effective.bundle
    rule = next((r for r in bundle.rules if r.id.lower() == item.lower()), None)
    if rule is not None:
        rem = next((r for r in bundle.remediations if r.id == rule.remediation), None)
        refs = bundle.mappings.rules.get(rule.id, [])
        console.print(
            f"[bold]{escape(rule.id)}[/] {escape(rule.title)}\n{escape(rule.description)}\n",
            markup=True,
        )
        console.print(
            yaml.safe_dump(
                {
                    "match": rule.match.model_dump(
                        mode="json", exclude_none=True, exclude_defaults=True
                    )
                },
                sort_keys=False,
            )
        )
        for dl_id in rule.deadlines:
            dl = effective.deadline(dl_id)
            console.print(
                f"deadline {dl.date}{' (hard)' if dl.hard else ''}: {dl.title} [{dl.source}]"
            )
        if rem:
            console.print(f"\nremediation: {rem.title}. {rem.summary}")
            for i, step in enumerate(rem.steps, 1):
                console.print(f"  {i}. {step}")
            console.print(f"  verify: {rem.verify}")
        for ref in refs:
            r = bundle.mappings.references.get(ref)
            if r:
                console.print(f"maps to {r.regulation}: {r.title}")
        return
    alg = next((a for a in bundle.algorithms if a.id.lower() == item.lower()), None)
    if alg is None:
        raise SpektriError(f"no rule or algorithm called {item!r}")
    status = effective.status(alg.id)
    style = STATUS_STYLE.get(status, "default")
    console.print(f"[bold]{escape(alg.id)}[/] status [{style}]{escape(status)}[/]", markup=True)
    console.print(yaml.safe_dump(alg.model_dump(mode="json", exclude_none=True), sort_keys=False))


@policy_app.command("import", short_help="Import a signed policy bundle from a file.")
@cli_errors
def policy_import(
    bundle: Annotated[
        Path, typer.Argument(help="Bundle YAML; its .minisig and .mldsa65.sig must sit next to it.")
    ],
    allow_expired: Annotated[
        bool,
        typer.Option("--allow-expired", help="Accept an expired bundle (air-gapped sites only)."),
    ] = False,
) -> None:
    """Import a signed policy bundle (for air-gapped sites or manual updates)."""
    loaded = import_bundle(bundle, installed_policy_dir(), allow_expired=allow_expired)
    with open_store() as store:
        audit_log(store).record(
            "policy.import",
            loaded.version,
            sha256=loaded.sha256,
            signers=loaded.verification.signers,
        )
    console.print(f"Imported policy {loaded.version} (sha256 {loaded.sha256}).")
    print_policy_warnings(loaded)


@policy_app.command("update")
@cli_errors
def policy_update() -> None:
    """Online updates are opt-in and not configured in this build."""
    console.print(
        "Spektri does not contact any server by default, and online policy updates are not "
        "configured in this build.\nDownload a bundle with its two signature files from the "
        "project's releases, then run:\n  spektri policy import spektri-policy-<version>.yaml"
    )


# --------------------------------------------------------------------------- assets
@assets_app.command("show")
@cli_errors
def assets_show(run: RunOpt = None) -> None:
    """List the assets of a run with their scores."""
    with open_store() as store:
        scan_run = _run_or_fail(store, run)
        assets = store.get_assets(scan_run.id)
        scores = store.get_run_summary(scan_run.id).get("asset_scores", {})
    table = Table(box=None, header_style="bold")
    for col in ("Score", "Asset", "Type", "Owner", "Criticality", "Exposure", "Shelf life"):
        table.add_column(col)
    for a in sorted(assets, key=lambda a: -scores.get(a.id, 0)):
        table.add_row(
            str(scores.get(a.id, 0)),
            a.name,
            a.type.value,
            a.owner or "-",
            a.criticality.value,
            a.exposure.value,
            f"{a.data_shelf_life_years:g} y",
        )
    console.print(table)


@assets_app.command("import", short_help="Convert a CSV asset list into assets.yaml.")
@cli_errors
def assets_import(
    csv_file: Annotated[
        Path,
        typer.Argument(
            help="CSV with columns name, match, owner, criticality, "
            "upgradability, data_shelf_life_years, dora_cif."
        ),
    ],
    output: Annotated[Path, typer.Option("--output", "-o")] = DEFAULT_ASSETS,
    force: Annotated[bool, typer.Option("--force")] = False,
) -> None:
    """Convert a CSV asset list (for example from a CMDB export) into assets.yaml."""
    from spektri.core.assets import (  # noqa: PLC0415
        AssetEntry,
        AssetsFile,
        dump_assets,
        load_assets,
    )

    existing = load_assets(output) if file_present(output) and not force else AssetsFile()
    rows = read_csv(csv_file).rows
    for row in rows:
        data: dict[str, Any] = {k: v for k, v in row.items() if v}
        for field in ("type", "criticality", "exposure", "upgradability"):
            if field in data:
                data[field] = data[field].lower()  # spreadsheets write "High"
        if "match" in data:
            data["match"] = [
                m.strip() for m in data["match"].replace(";", ",").split(",") if m.strip()
            ]
        if "tags" in data:
            data["tags"] = [t.strip() for t in data["tags"].split(",") if t.strip()]
        for flag in ("dora_cif", "nis2_scope"):
            if flag in data:
                data[flag] = data[flag].lower() in ("1", "true", "yes", "y")
        try:
            existing.assets.append(AssetEntry.model_validate(data))
        except ValueError as exc:
            raise SpektriError(f"row {data.get('name', '?')!r}: {exc}") from exc
    output.write_text(dump_assets(existing), encoding="utf-8")
    console.print(f"wrote {len(rows)} asset(s) to {output}")


# --------------------------------------------------------------------------- audit
@audit_app.command("show")
@cli_errors
def audit_show(limit: Annotated[int, typer.Option("--limit", "-n")] = 50) -> None:
    """Show the newest audit events."""
    with open_store() as store:
        events = audit_log(store).events()
    for e in events[-limit:]:
        details = ", ".join(f"{k}={v}" for k, v in e.details.items())
        console.print(
            f"{e.ts:%Y-%m-%d %H:%M:%S} {e.actor:<12} {e.action:<16} {e.target} {details}",
            soft_wrap=True,
        )


@audit_app.command("verify")
@cli_errors
def audit_verify() -> None:
    """Check the audit log's hash chain for tampering."""
    with open_store() as store:
        ok, message = audit_log(store).verify()
    if ok:
        console.print(f"OK  {message}")
    else:
        err.print(f"[bold red]TAMPERED[/] {escape(message)}", markup=True)
        raise typer.Exit(EXIT_ERROR)


# --------------------------------------------------------------------------- scope
@scope_app.command("hash", short_help="Print the scope hash and the DNS records to publish.")
@cli_errors
def scope_hash(scope: ScopeOpt = DEFAULT_SCOPE) -> None:
    """Print the scope hash, and the DNS TXT records that prove domain control."""
    loaded = load_scope(scope)
    digest = loaded.sha256()
    console.print(digest)
    names = proof_names(loaded)
    if not names:
        return
    signer, problem = scope_signer(loaded)
    if signer:
        err.print("DNS record naming the signing key (stays valid when the scope is renewed):")
        for record in preferred_records(loaded):
            err.print(f"  {record}", soft_wrap=True)
        err.print("Or, valid for this exact file only:")
    elif problem:
        err.print(f"warning: {problem}; re-sign it with: spektri scope sign --scope {scope}")
    indent = "  " if signer else ""
    for name in names:
        err.print(indent + proof_record(name, digest), soft_wrap=True)


@scope_app.command("sign", short_help="Sign a scope so one DNS record outlasts renewals.")
@cli_errors
def scope_sign(scope: ScopeOpt = DEFAULT_SCOPE) -> None:
    """Sign a scope file with your Spektri key, so that one DNS record naming the key
    approves it and keeps approving it when the scope is renewed."""
    loaded = load_scope(scope)
    signed = sign_scope(loaded, load_or_create_signing_key())
    write_scope(scope, signed)
    console.print(f"signed {scope} with {signed.signing_key}")
    wizard.print_dns_records(signed)


@scope_app.command("renew")
@cli_errors
def scope_renew(
    scope: ScopeOpt = DEFAULT_SCOPE,
    days: Annotated[
        int | None,
        typer.Option("--days", help="New validity in days (default: as long as before)."),
    ] = None,
    approver: Annotated[
        str | None, typer.Option("--approver", help="A new approver, if it changed.")
    ] = None,
    ticket: Annotated[
        str | None, typer.Option("--ticket", help="A new approval ticket, if there is one.")
    ] = None,
) -> None:
    """Make a scope valid from today again, and sign it. Targets stay the same."""
    loaded = load_scope(scope)
    before, _ = scope_signer(loaded)
    renewed = renew_scope(loaded, today=date.today(), days=days, approver=approver, ticket=ticket)
    renewed = sign_scope(renewed, load_or_create_signing_key())
    write_scope(scope, renewed)
    console.print(
        f"renewed {scope}: valid from {renewed.valid_from} until {renewed.valid_until}, "
        f"approved by {renewed.approver} (ticket {renewed.ticket})"
    )
    if proof_names(renewed):
        if before == renewed.signing_key:
            console.print("DNS records that name your signing key stay valid: nothing to change.")
        else:
            if before:
                err.print(
                    f"[yellow]warning:[/] the scope was signed by another key ({escape(before)}); "
                    "DNS records naming that key do not approve it now.",
                    markup=True,
                    soft_wrap=True,
                )
            wizard.print_dns_records(renewed)
    if load_pack(scope.parent) is None and file_present(scope.parent / "assets.yaml"):
        console.print("To send a client the renewed pack, run:")
        console.print(f"  spektri pack --dir {scope.parent}", soft_wrap=True)


@scope_app.command("show")
@cli_errors
def scope_show(scope: ScopeOpt = DEFAULT_SCOPE) -> None:
    """Validate a scope file and list the targets it would scan."""
    loaded = load_scope(scope)
    guard = ScopeGuard(loaded)
    for key, value in scope_summary(loaded).items():
        console.print(f"{key:<12} {value}")
    if guard.signer:
        console.print(f"{'signed by':<12} {guard.signer}")
    elif guard.signature_problem:
        console.print(f"{'signature':<12} not valid: {guard.signature_problem}")
    else:
        console.print(f"{'signature':<12} none (spektri scope sign adds one)")
    specs = guard.planned_targets()
    console.print(f"\n{plural(len(specs), 'planned endpoint')}:")
    for spec in specs[:50]:
        console.print(f"  {spec.protocol or 'auto'}://{spec.host}:{spec.port}")
    if len(specs) > 50:
        console.print(f"  ... and {len(specs) - 50} more")


@app.command("where")
@cli_errors
def where() -> None:
    """Show where Spektri keeps its data."""
    console.print(f"data      {data_dir()}")
    console.print(f"database  {db_path()}")
    console.print(f"policies  {installed_policy_dir()}")
    console.print(f"scope key {signing_key_path()}")


def main() -> None:
    # No arguments in an interactive window (a double-click, or plain "spektri" typed in a
    # terminal): guided mode. Without a terminal, for scripts, the help and exit code 2.
    if len(sys.argv) == 1 and guided.is_interactive():
        sys.argv.append("start")
    # Commands map errors to exit codes themselves (cli_errors); this is the last resort,
    # so that nothing can crash with exit 1, which means "findings" to a CI gate.
    try:
        app()
    except Exception as exc:
        err.print(f"internal error: {type(exc).__name__}: {exc}")
        raise SystemExit(EXIT_ERROR) from None


if __name__ == "__main__":
    main()
