"""Asset context from ``assets.yaml`` (spec 5.1).

Each asset says who owns it, how critical it is, how long its data must stay
confidential (data shelf life) and how hard it is to upgrade. Endpoints that match
no asset get an automatic asset with per-type defaults; exposure is then inferred
from the address class (public = internet, private = internal, loopback = isolated).
"""

from __future__ import annotations

import fnmatch
import ipaddress
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from spektri.core.errors import SpektriError
from spektri.core.ids import stable_key
from spektri.core.models import Asset, AssetType, Criticality, Exposure, Upgradability
from spektri.core.textio import read_text

SHELF_LIFE_CHOICES = (2, 7, 10, 25)


class AssetDefaults(BaseModel):
    model_config = ConfigDict(extra="forbid")
    criticality: Criticality = Criticality.MEDIUM
    upgradability: Upgradability = Upgradability.PACKAGE
    data_shelf_life_years: float = 7.0
    exposure: Exposure | None = None  # None = infer from address


TYPE_DEFAULTS: dict[AssetType, AssetDefaults] = {
    AssetType.ENDPOINT: AssetDefaults(),
    AssetType.HOST: AssetDefaults(),
    AssetType.APP: AssetDefaults(),
    AssetType.REPO: AssetDefaults(upgradability=Upgradability.CONFIG),
    AssetType.KMS: AssetDefaults(upgradability=Upgradability.CONFIG),
    AssetType.APPLIANCE: AssetDefaults(upgradability=Upgradability.VENDOR),
    AssetType.DEVICE: AssetDefaults(upgradability=Upgradability.FIRMWARE),
}


class AssetEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    type: AssetType = AssetType.ENDPOINT
    match: list[str] = Field(default_factory=list)
    owner: str | None = None
    business_service: str | None = None
    criticality: Criticality | None = None
    dora_cif: bool = False
    nis2_scope: bool = False
    data_shelf_life_years: float | None = None
    upgradability: Upgradability | None = None
    exposure: Exposure | None = None
    tags: list[str] = Field(default_factory=list)


class AssetsFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = 1
    defaults: dict[AssetType, AssetDefaults] = Field(default_factory=dict)
    assets: list[AssetEntry] = Field(default_factory=list)


def load_assets(path: Path | None) -> AssetsFile:
    """Load an assets file. ``None`` means none was given or found; a missing file given
    by name is an error, so a mistyped path is never silently ignored."""
    if path is None:
        return AssetsFile()
    try:
        data: Any = yaml.safe_load(read_text(path)) or {}
        return AssetsFile.model_validate(data)
    except OSError as exc:
        raise SpektriError(f"cannot read assets file {path}: {exc}") from exc
    except (yaml.YAMLError, ValidationError) as exc:
        raise SpektriError(f"assets file {path} is invalid:\n{exc}") from exc


def _matches(entry: AssetEntry, host: str, ip: str, port: int | None) -> bool:
    for raw in entry.match:
        pattern = raw.strip().lower()
        if "/" in pattern:
            try:
                if ip and ipaddress.ip_address(ip) in ipaddress.ip_network(pattern, strict=False):
                    return True
            except ValueError:
                continue
            continue
        target_host, _, target_port = (
            pattern.rpartition(":") if pattern.count(":") == 1 else (pattern, "", "")
        )
        if target_port and port is not None and target_port != str(port):
            continue
        if fnmatch.fnmatchcase(host, target_host) or (ip and target_host == ip):
            return True
    return False


class AssetResolver:
    def __init__(self, assets_file: AssetsFile | None = None) -> None:
        self.file = assets_file or AssetsFile()
        self._cache: dict[str, Asset] = {}

    def defaults_for(self, asset_type: AssetType) -> AssetDefaults:
        return self.file.defaults.get(asset_type) or TYPE_DEFAULTS[asset_type]

    def resolve(
        self, host: str, ip: str = "", port: int | None = None, exposure_hint: str = "internal"
    ) -> Asset:
        for entry in self.file.assets:
            if _matches(entry, host, ip, port):
                return self._from_entry(entry, exposure_hint)
        return self._auto(host, exposure_hint)

    def _from_entry(self, entry: AssetEntry, exposure_hint: str) -> Asset:
        asset_id = stable_key("asset", entry.name)
        if asset_id in self._cache:
            return self._cache[asset_id]
        defaults = self.defaults_for(entry.type)
        asset = Asset(
            id=asset_id,
            name=entry.name,
            type=entry.type,
            owner=entry.owner,
            business_service=entry.business_service,
            criticality=entry.criticality or defaults.criticality,
            dora_cif=entry.dora_cif,
            nis2_scope=entry.nis2_scope,
            data_shelf_life_years=entry.data_shelf_life_years or defaults.data_shelf_life_years,
            upgradability=entry.upgradability or defaults.upgradability,
            exposure=entry.exposure or defaults.exposure or Exposure(exposure_hint),
            tags=entry.tags,
        )
        self._cache[asset_id] = asset
        return asset

    def _auto(self, host: str, exposure_hint: str) -> Asset:
        asset_id = stable_key("asset", "auto", host)
        if asset_id in self._cache:
            return self._cache[asset_id]
        defaults = self.defaults_for(AssetType.ENDPOINT)
        asset = Asset(
            id=asset_id,
            name=host,
            type=AssetType.ENDPOINT,
            criticality=defaults.criticality,
            data_shelf_life_years=defaults.data_shelf_life_years,
            upgradability=defaults.upgradability,
            exposure=defaults.exposure or Exposure(exposure_hint),
            tags=["auto"],
        )
        self._cache[asset_id] = asset
        return asset


def dump_assets(assets_file: AssetsFile) -> str:
    header = (
        "# Spektri asset context. Each asset can match host, host:port, wildcard or CIDR.\n"
        "# criticality: critical|high|medium|low  upgradability: "
        "config|package|vendor|firmware|hardware\n"
        "# exposure: internet|partner|internal|isolated (omit to infer from the address)\n"
    )
    data = assets_file.model_dump(mode="json", exclude_none=True)
    return header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
