"""Where Spektri keeps its data: one private directory per user, nothing elsewhere."""

from __future__ import annotations

import os
from pathlib import Path


def data_dir() -> Path:
    """Return the data directory, creating it with owner-only permissions.

    ``SPEKTRI_HOME`` overrides the XDG default (``~/.local/share/spektri``).
    """
    override = os.environ.get("SPEKTRI_HOME")
    if override:
        base = Path(override).expanduser()
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        base = (Path(xdg) if xdg else Path.home() / ".local" / "share") / "spektri"
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    return base


def config_file() -> Path:
    override = os.environ.get("SPEKTRI_HOME")
    if override:
        return Path(override).expanduser() / "config.yaml"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "spektri" / "config.yaml"


def db_path() -> Path:
    return data_dir() / "spektri.db"


def installed_policy_dir() -> Path:
    path = data_dir() / "policy"
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path
