"""``spektri init``: a short wizard that writes scope.yaml, assets.yaml and the config.

Every question has a flag, so the wizard also runs non-interactively (CI, Ansible).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import typer

from spektri.cli.common import console, load_policy
from spektri.core.assets import (
    SHELF_LIFE_CHOICES,
    AssetDefaults,
    AssetEntry,
    AssetsFile,
    dump_assets,
)
from spektri.core.config import load_settings, save_settings
from spektri.core.errors import SpektriError
from spektri.core.models import AssetType, Criticality
from spektri.core.scope import (
    Exclusions,
    ScopeFile,
    default_scope,
    dump_scope,
    host_port,
    normalise_host,
    parse_endpoint,
    preferred_records,
    scope_signer,
)
from spektri.core.scope_signing import load_or_create_signing_key, sign_scope, signing_key_path
from spektri.core.textio import file_present, read_csv

SHELF_LIFE_HELP = {
    2: "operational data, short-lived secrets",
    7: "typical business and customer records (default)",
    10: "financial records, contracts, most regulated data",
    25: "health, identity, state or long-term trade secrets",
}


@dataclass
class Answers:
    profiles: list[str]
    hosts: list[str] = field(default_factory=list)
    cidrs: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=lambda: [443])
    approver: str = ""
    ticket: str = ""
    validity_days: int = 30
    shelf_life: int = 7
    ot_exclude: list[str] = field(default_factory=list)
    assets: list[AssetEntry] = field(default_factory=list)
    scan: bool = False


def _split(values: list[str]) -> list[str]:
    out: list[str] = []
    for value in values:
        out += [v.strip() for v in value.replace(";", ",").split(",") if v.strip()]
    return out


def classify_targets(items: list[str]) -> tuple[list[str], list[str], list[str]]:
    """Sort targets into hosts, CIDRs and explicit endpoints."""
    hosts: list[str] = []
    cidrs: list[str] = []
    endpoints: list[str] = []
    for item in items:
        if "/" in item and "://" not in item:
            try:
                cidrs.append(str(ipaddress.ip_network(item, strict=False)))
            except ValueError as exc:
                raise SpektriError(f"{item!r} is not a valid CIDR") from exc
        elif "://" in item or item.startswith("[") or item.count(":") == 1:
            spec = parse_endpoint(item)
            endpoints.append(
                f"{spec.protocol + '://' if spec.protocol else ''}{host_port(spec.host, spec.port)}"
            )
        else:
            hosts.append(normalise_host(item))
    return hosts, cidrs, endpoints


def classify_exclusions(items: list[str]) -> tuple[list[str], list[str]]:
    """Sort OT exclusions into host names and CIDRs. Exclusions cover whole hosts, so a
    port or protocol given with an address is dropped and the address is kept."""
    hosts: list[str] = []
    cidrs: list[str] = []
    for item in items:
        if "/" in item and "://" not in item:
            try:
                cidrs.append(str(ipaddress.ip_network(item, strict=False)))
            except ValueError as exc:
                raise SpektriError(f"{item!r} is not a valid CIDR") from exc
            continue
        host = parse_endpoint(item).host
        if _is_ip(host):
            cidrs.append(str(ipaddress.ip_network(host)))
        else:
            hosts.append(host)
    return hosts, cidrs


def read_targets_csv(path: Path) -> tuple[list[str], list[AssetEntry]]:
    targets: list[str] = []
    assets: list[AssetEntry] = []
    table = read_csv(path)
    if "target" not in table.columns:
        raise SpektriError(f"{path} needs a 'target' column")
    for row in table.rows:
        target = row.get("target", "")
        if not target:
            continue
        targets.append(target)
        if row.get("owner") or row.get("criticality") or row.get("name"):
            try:
                assets.append(
                    AssetEntry(
                        name=row.get("name") or target,
                        match=[target],
                        owner=row.get("owner") or None,
                        criticality=Criticality(row["criticality"].lower())
                        if row.get("criticality")
                        else None,
                    )
                )
            except ValueError as exc:
                raise SpektriError(f"{path}: row {target!r}: {exc}") from exc
    return targets, assets


def collect_answers(
    *,
    profiles: list[str] | None,
    targets: list[str] | None,
    targets_csv: Path | None,
    ports: list[int] | None,
    approver: str | None,
    ticket: str | None,
    validity_days: int,
    shelf_life: int | None,
    ot_exclude: list[str] | None,
    scan: bool | None,
    interactive: bool,
) -> Answers:
    _, effective = load_policy()
    bundle = effective.bundle
    known = {p.id for p in bundle.profiles}
    default_profile = next(p.id for p in bundle.profiles if p.default)

    # 1. profiles
    if not profiles and interactive:
        console.print("[bold]1. Which rules apply to you?[/]", markup=True)
        for p in bundle.profiles:
            console.print(f"   {p.id:<24} {p.title}")
        reply = typer.prompt("Profiles (comma-separated)", default=default_profile)
        profiles = _split([reply])
    chosen = _split(profiles or [default_profile])
    unknown = [p for p in chosen if p not in known]
    if unknown:
        raise SpektriError(
            f"unknown profile(s): {', '.join(unknown)}; known: {', '.join(sorted(known))}"
        )

    # 2. targets
    items = _split(targets or [])
    assets: list[AssetEntry] = []
    if targets_csv:
        csv_targets, assets = read_targets_csv(targets_csv)
        items += csv_targets
    if not items and interactive:
        console.print(
            "\n[bold]2. What may Spektri look at?[/] Hostnames, IPs, CIDRs or HOST:PORT. "
            "Internet hosts need a DNS TXT proof (shown at the end).",
            markup=True,
        )
        items = _split([typer.prompt("Targets (comma-separated)")])
    if not items:
        raise SpektriError("no targets given; use --target or --targets-csv")
    hosts, cidrs, endpoints = classify_targets(items)
    if ports is None and interactive and (hosts or cidrs):
        reply = typer.prompt("Ports to check on those hosts", default="443")
        try:
            ports = [int(p) for p in _split([reply])]
        except ValueError as exc:
            raise SpektriError(f"ports must be numbers, not {reply!r}") from exc

    # 3. approval
    if not approver and interactive:
        console.print(
            "\n[bold]3. Who approved this scan?[/] Spektri records the approver and the "
            "ticket in every run.",
            markup=True,
        )
        approver = typer.prompt("Approver (name or role)")
    if not ticket and interactive:
        ticket = typer.prompt("Change or approval ticket")
    if not approver or not ticket:
        raise SpektriError("--approver and --ticket are required (a scan needs a named approval)")

    # 4. data shelf life
    if shelf_life is None and interactive:
        console.print(
            "\n[bold]4. How long must your data stay confidential?[/] "
            "(the 'x' in Mosca's inequality)",
            markup=True,
        )
        for years, text in SHELF_LIFE_HELP.items():
            console.print(f"   {years:>2} years  {text}")
        shelf_life = typer.prompt("Years", default=7, type=int)
    shelf = shelf_life if shelf_life is not None else 7
    if shelf not in SHELF_LIFE_CHOICES:
        raise SpektriError(f"--shelf-life must be one of {', '.join(map(str, SHELF_LIFE_CHOICES))}")

    # 5. OT devices
    excluded = _split(ot_exclude or [])
    if ot_exclude is None and interactive:
        console.print(
            "\n[bold]5. Are there OT, ICS or medical devices in those ranges?[/] "
            "Spektri will never probe addresses you exclude here.",
            markup=True,
        )
        if typer.confirm("Exclude some addresses?", default=False):
            excluded = _split([typer.prompt("Addresses or CIDRs to exclude")])

    # 6. first scan
    if scan is None:
        scan = interactive and typer.confirm("\n6. Run a first scan now?", default=True)

    return Answers(
        profiles=chosen,
        hosts=hosts,
        cidrs=cidrs,
        endpoints=endpoints,
        ports=ports or [443],
        approver=approver,
        ticket=ticket,
        validity_days=validity_days,
        shelf_life=shelf,
        ot_exclude=excluded,
        assets=assets,
        scan=scan,
    )


def write_files(
    answers: Answers,
    directory: Path,
    *,
    force: bool = False,
    name: str | None = None,
    save_profiles: bool = True,
) -> list[Path]:
    """Write a signed scope.yaml and assets.yaml (and, by default, remember the profiles)."""
    directory.mkdir(parents=True, exist_ok=True)
    scope_path = directory / "scope.yaml"
    assets_path = directory / "assets.yaml"
    for path in (scope_path, assets_path):
        if file_present(path) and not force:
            raise SpektriError(f"{path} already exists; use --force to overwrite")
    if not 1 <= answers.validity_days <= 365:
        raise SpektriError("--validity-days must be between 1 and 365")

    scope = default_scope(
        name=name or directory.resolve().name or "spektri",
        approver=answers.approver,
        ticket=answers.ticket,
        hosts=answers.hosts,
        cidrs=answers.cidrs,
        ports=answers.ports,
        endpoints=answers.endpoints,
        validity_days=answers.validity_days,
    )
    ex_hosts, ex_cidrs = classify_exclusions(answers.ot_exclude)
    scope.exclude = Exclusions(hosts=ex_hosts, cidrs=ex_cidrs)
    scope = sign_scope(scope, load_or_create_signing_key())
    scope_path.write_text(dump_scope(scope), encoding="utf-8")

    defaults = {AssetType.ENDPOINT: AssetDefaults(data_shelf_life_years=float(answers.shelf_life))}
    assets_path.write_text(
        dump_assets(AssetsFile(defaults=defaults, assets=answers.assets)), encoding="utf-8"
    )

    if not save_profiles:
        return [scope_path, assets_path]
    settings = load_settings()
    settings.policy.profiles = answers.profiles
    config = save_settings(settings)
    return [scope_path, assets_path, config]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def print_next_steps(answers: Answers, directory: Path, *, show_command: bool = True) -> None:
    from spektri.core.scope import load_scope  # noqa: PLC0415

    scope = load_scope(directory / "scope.yaml")
    console.print(f"\nScope hash: {scope.sha256()}")
    print_dns_records(scope)
    if show_command:
        console.print(
            f"\nNext: spektri scan network --scope {directory / 'scope.yaml'} --report report.html"
        )


def print_dns_records(scope: ScopeFile) -> None:
    """Tell the reader which DNS records internet targets need, if any."""
    records = preferred_records(scope)
    if not records:
        return
    console.print(
        "Internet-facing hosts need proof that the domain owner approved the scan. Publish "
        "these DNS records (one record on a parent domain also covers the hosts under it):"
    )
    for record in records:
        console.print(f"  {record}", soft_wrap=True)  # one line, so it copies cleanly
    signer, _ = scope_signer(scope)
    if signer:
        console.print(
            "The record names your Spektri signing key, so it stays valid when you renew the "
            "scope with 'spektri scope renew'. Deleting it withdraws the approval. "
            f"Keep a backup of {signing_key_path()}."
        )
    console.print("Internal addresses (RFC 1918, loopback, link-local) need no DNS proof.")
