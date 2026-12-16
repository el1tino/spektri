"""``spektri new-client``: from a client's name to an assessment pack in one step.

It asks the client's name, who receives the results (remembered for next time) and the
same questions as ``spektri init``. It then writes a signed scope into a folder named
after the client and builds the pack zip next to it.
"""

from __future__ import annotations

from pathlib import Path

import typer

from spektri.cli import wizard
from spektri.cli.common import console
from spektri.cli.pack import PackResult, build_pack, bundled_program, find_program, slug
from spektri.core.config import load_settings, save_settings
from spektri.core.errors import SpektriError
from spektri.core.redact import RedactionMode
from spektri.core.textio import file_present


def new_client(
    base: Path,
    *,
    client: str | None = None,
    consultant: str | None = None,
    profiles: list[str] | None = None,
    targets: list[str] | None = None,
    targets_csv: Path | None = None,
    ports: list[int] | None = None,
    approver: str | None = None,
    ticket: str | None = None,
    validity_days: int = 30,
    shelf_life: int | None = None,
    ot_exclude: list[str] | None = None,
    program: Path | None = None,
    redaction: RedactionMode = RedactionMode.SHARE,
    output: Path | None = None,
    force: bool = False,
    interactive: bool = True,
) -> tuple[Path, PackResult]:
    """Return the client's folder (keep it for renewals) and the pack built from it."""
    settings = load_settings()
    if not client and interactive:
        console.print("[bold]Which organisation is this assessment for?[/]", markup=True)
        client = typer.prompt("Client name")
    client = (client or "").strip()
    if not client:
        raise SpektriError("--client is required")
    if not consultant and interactive:
        consultant = typer.prompt(
            "Your name and e-mail (the client sends the results to you)",
            default=settings.consultant or None,
        )
    consultant = (consultant or settings.consultant or "").strip()
    if not consultant:
        raise SpektriError("--consultant is required, e.g. --consultant 'Name <email>'")

    folder = base / slug(client)
    scope_path = folder / "scope.yaml"
    if file_present(scope_path) and not force:
        raise SpektriError(
            f"{scope_path} already exists. To renew that client's scope, run: "
            f"spektri scope renew --scope {scope_path}  and then: spektri pack --dir {folder}  "
            "(or add --force to start that client again)"
        )
    if interactive:
        console.print(
            f"\nNow the scope for {client}: what Spektri may check and who at {client} approved it."
        )
    answers = wizard.collect_answers(
        profiles=profiles,
        targets=targets,
        targets_csv=targets_csv,
        ports=ports,
        approver=approver,
        ticket=ticket,
        validity_days=validity_days,
        shelf_life=shelf_life,
        ot_exclude=ot_exclude,
        scan=False,
        interactive=interactive,
    )

    program = program or bundled_program()
    if program is None and interactive:
        reply = typer.prompt(
            "\nSpektri release zip to put in the pack, so the client installs nothing "
            "(press Enter to skip)",
            default="",
            show_default=False,
        )
        cleaned = reply.strip().strip('"').strip("'")
        program = Path(cleaned) if cleaned else None
    if program is not None:
        find_program(program)  # a wrong path fails before anything is written

    for path in wizard.write_files(answers, folder, force=force, name=client, save_profiles=False):
        console.print(f"wrote {path}")
    if settings.consultant != consultant:
        settings.consultant = consultant
        save_settings(settings)
    result = build_pack(
        folder,
        client=client,
        consultant=consultant,
        output=output or base / f"{slug(client)}-spektri.zip",
        program=program,
        profiles=answers.profiles,
        redaction=redaction,
    )
    return folder, result
