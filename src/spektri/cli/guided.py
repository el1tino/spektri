"""Helpers for guided mode (``spektri start``), which is what double-clicking Spektri runs.

A program started by a double-click owns its console window, and Windows closes that
window the moment the program exits, so guided mode waits for Enter first. It does not
wait when run from a terminal, where the window stays open anyway.
"""

from __future__ import annotations

import contextlib
import os
import sys
import webbrowser
from pathlib import Path

PAUSE_ENV = "SPEKTRI_PAUSE"  # 1: always wait for Enter at the end; 0: never
NO_BROWSER_ENV = "SPEKTRI_NO_BROWSER"  # set: never open the report in a browser
# os.name, not sys.platform: mypy would treat the Windows branches as unreachable elsewhere.
WINDOWS = os.name == "nt"
_YES = {"1", "true", "yes", "on"}
_NO = {"0", "false", "no", "off"}


def is_interactive() -> bool:
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):  # streams replaced or closed
        return False


def _windows_console_is_ours() -> bool:
    """True when no shell shares this console: the program was double-clicked."""
    if not WINDOWS:
        return False
    import ctypes  # noqa: PLC0415

    kernel32 = getattr(ctypes, "windll").kernel32  # noqa: B009 - exists on Windows only
    processes = (ctypes.c_uint32 * 8)()
    count = int(kernel32.GetConsoleProcessList(processes, 8))
    # A one-file build runs as two processes (bootloader and Python); a folder build as one.
    meipass = getattr(sys, "_MEIPASS", "")
    alone = 2 if meipass and Path(meipass).name.startswith("_MEI") else 1
    return 0 < count <= alone


def should_pause() -> bool:
    value = os.environ.get(PAUSE_ENV, "").strip().lower()
    if value in _YES:
        return True
    if value in _NO:
        return False
    try:
        return _windows_console_is_ours()
    except (OSError, AttributeError, ValueError):
        return False


def wait_before_closing() -> None:
    if not should_pause():
        return
    with contextlib.suppress(EOFError, KeyboardInterrupt, OSError):
        input("\nPress Enter to close this window.")


def open_in_browser(path: Path) -> bool:
    """Open a local report. Never starts a text-mode browser inside the terminal."""
    if os.environ.get(NO_BROWSER_ENV):
        return False
    try:
        if WINDOWS:
            getattr(os, "startfile")(path.resolve())  # noqa: B009 - exists on Windows only
            return True
        if sys.platform != "darwin" and not (
            os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
        ):
            return False  # no desktop: webbrowser would fall back to lynx or w3m here
        return webbrowser.open(path.resolve().as_uri())
    except (OSError, webbrowser.Error):
        return False
