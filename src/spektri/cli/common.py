"""Shared CLI helpers: consoles, error handling, policy and store loading."""

from __future__ import annotations

import functools
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

import typer
from rich.console import Console
from rich.markup import escape

from spektri.core.audit import AuditLog
from spektri.core.config import Settings, load_settings
from spektri.core.errors import EXIT_ERROR, SpektriError
from spektri.core.paths import db_path, installed_policy_dir
from spektri.core.store import Store
from spektri.core.textio import file_present
from spektri.policy.effective import EffectivePolicy
from spektri.policy.loader import LoadedPolicy, current_policy, load_local_overrides

# Markup is off by default: hosts, banners, file names and error messages can contain
# text like "[/x]" that Rich would parse as markup, mangle or crash on. Lines that use
# styles pass markup=True and wrap every value in escape().
console = Console(highlight=False, markup=False)
err = Console(stderr=True, highlight=False, markup=False)

P = ParamSpec("P")
R = TypeVar("R")

PRIORITY_STYLE = {"P1": "bold red", "P2": "dark_orange", "P3": "yellow", "P4": "grey50"}
STATUS_STYLE = {
    "approved": "green",
    "approved-hybrid": "green",
    "transitional": "yellow",
    "deprecated": "red",
    "disallowed": "bold red",
    "unclassified": "grey50",
}
DEFAULT_LOCAL_POLICY = Path("policy.local.yaml")
DEFAULT_SCOPE = Path("scope.yaml")
DEFAULT_ASSETS = Path("assets.yaml")


def cli_errors[**P, R](func: Callable[P, R]) -> Callable[P, R]:
    """Turn Spektri errors into a message and the documented exit code (spec 8.1)."""

    @functools.wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return func(*args, **kwargs)
        except SpektriError as exc:
            err.print(f"[bold red]error:[/] {escape(str(exc))}", markup=True, soft_wrap=True)
            raise typer.Exit(exc.exit_code) from None
        except KeyboardInterrupt:
            err.print("interrupted")
            raise typer.Exit(EXIT_ERROR) from None
        except typer.Abort:
            # A prompt was cancelled (Ctrl+C) or its input ended. The framework would exit
            # 1, which means "findings at or above --fail-on" to a CI gate.
            err.print("\ncancelled")
            raise typer.Exit(EXIT_ERROR) from None
        except typer.Exit:
            raise  # typer.Exit carries the documented exit codes
        except Exception as exc:
            if type(exc).__module__.split(".")[0] in ("typer", "click"):
                raise  # usage errors: the CLI framework prints them with exit code 2
            # An unexpected error must not exit 1, which means "findings at or above
            # --fail-on" to a CI gate.
            if os.environ.get("SPEKTRI_DEBUG"):
                err.print_exception()
            err.print(
                f"[bold red]internal error:[/] {escape(type(exc).__name__)}: {escape(str(exc))}\n"
                "This is a bug in Spektri. Run again with SPEKTRI_DEBUG=1 for the traceback "
                "and report it.",
                markup=True,
                soft_wrap=True,
            )
            raise typer.Exit(EXIT_ERROR) from None

    return wrapper


def refuse_root(allow_root: bool) -> None:
    """Spektri needs no privileges: refuse to run as root unless explicitly allowed."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0 and not allow_root:
        err.print(
            "[bold red]error:[/] Spektri does not need root and refuses to run as root. "
            "Run it as an ordinary user, or pass --allow-root if you must.",
            markup=True,
        )
        raise typer.Exit(EXIT_ERROR)


def settings() -> Settings:
    return load_settings()


def load_policy(
    profiles: list[str] | None = None, local_path: Path | None = None
) -> tuple[LoadedPolicy, EffectivePolicy]:
    cfg = settings()
    loaded = current_policy(installed_policy_dir())
    local = load_local_overrides(
        local_path or (DEFAULT_LOCAL_POLICY if file_present(DEFAULT_LOCAL_POLICY) else None)
    )
    effective = EffectivePolicy(loaded.bundle, profiles or cfg.policy.profiles, local)
    return loaded, effective


def print_policy_warnings(loaded: LoadedPolicy) -> None:
    for warning in loaded.warnings:
        err.print(f"[yellow]warning:[/] {escape(warning)}", markup=True, soft_wrap=True)


def open_store() -> Store:
    return Store(db_path())


def audit_log(store: Store) -> AuditLog:
    return AuditLog(store)


def default_if_exists(path: Path | None, default: Path) -> Path | None:
    if path is not None:
        return path
    return default if file_present(default) else None


def echo_json(data: Any) -> None:
    import json  # noqa: PLC0415

    sys.stdout.write(json.dumps(data, indent=2, default=str) + "\n")
