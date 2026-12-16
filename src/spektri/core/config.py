"""User configuration. Every network-facing or data-sharing option is off by default.

There is no telemetry, update check or crash reporting in Spektri. The keys below
exist so the defaults are visible and documented, not to turn such features on.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from spektri.core.errors import SpektriError
from spektri.core.paths import config_file
from spektri.core.textio import file_present, read_text


class PluginSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    allow_third_party: bool = False


class PolicySettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    auto_update: bool = False
    profiles: list[str] = Field(default_factory=lambda: ["eu-baseline"])


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plugins: PluginSettings = Field(default_factory=PluginSettings)
    policy: PolicySettings = Field(default_factory=PolicySettings)
    telemetry: bool = False  # documented for transparency; nothing reads it as "on"
    keep_runs: int = 20
    consultant: str | None = None  # who prepares assessment packs (spektri new-client)


def load_settings(path: Path | None = None) -> Settings:
    path = path or config_file()
    if not file_present(path):
        return Settings()
    try:
        data: Any = yaml.safe_load(read_text(path)) or {}
        settings = Settings.model_validate(data)
    except OSError as exc:
        raise SpektriError(f"cannot read config file {path}: {exc.strerror or exc}") from exc
    except (yaml.YAMLError, ValidationError) as exc:
        raise SpektriError(f"config file {path} is invalid:\n{exc}") from exc
    if settings.telemetry:
        raise SpektriError("telemetry is not implemented in Spektri; remove 'telemetry: true'")
    return settings


def save_settings(settings: Settings, path: Path | None = None) -> Path:
    path = path or config_file()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(yaml.safe_dump(settings.model_dump(mode="json"), sort_keys=False))
    return path
