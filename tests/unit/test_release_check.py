"""The release guard: tools/release_check.py refuses development keys and bad bundles."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest

from spektri import __version__
from spektri.policy.sign import SigningKeys, sign_bundle
from spektri.policy.verify import Keyring

ROOT = Path(__file__).resolve().parents[2]
BUNDLES = ROOT / "src" / "spektri" / "policy" / "bundles"


@pytest.fixture(scope="module")
def release_check() -> ModuleType:
    spec = importlib.util.spec_from_file_location("release_check", ROOT / "tools/release_check.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["release_check"] = module
    spec.loader.exec_module(module)
    return module


def _release_tree(tmp_path: Path, *, development: bool) -> tuple[Path, Path]:
    """A copy of the built-in bundles signed with fresh keys, and their keyring."""
    keys = SigningKeys.generate()
    keyring = tmp_path / "keyring.json"
    keyring.write_text(json.dumps(keys.keyring_json(development)))
    bundles = tmp_path / "bundles"
    bundles.mkdir()
    for bundle in BUNDLES.glob("spektri-policy-*.yaml"):
        copy = bundles / bundle.name
        shutil.copyfile(bundle, copy)
        sign_bundle(copy, keys, bundle.stem.removeprefix("spektri-policy-"))
    return keyring, bundles


def test_release_keys_pass(release_check: ModuleType, tmp_path: Path) -> None:
    keyring, bundles = _release_tree(tmp_path, development=False)
    assert release_check.problems(f"v{__version__}", keyring, bundles) == []
    assert release_check.problems(None, keyring, bundles) == []


def test_development_keys_fail(release_check: ModuleType, tmp_path: Path) -> None:
    keyring, bundles = _release_tree(tmp_path, development=True)
    found = release_check.problems(None, keyring, bundles)
    assert len(found) == 1 and "DEVELOPMENT" in found[0]


def test_wrong_tag_and_tampered_bundle_fail(release_check: ModuleType, tmp_path: Path) -> None:
    keyring, bundles = _release_tree(tmp_path, development=False)
    bundle = next(bundles.glob("*.yaml"))
    bundle.write_bytes(bundle.read_bytes() + b"\n# tampered\n")
    found = release_check.problems("v99.0.0", keyring, bundles)
    assert any("does not verify" in p for p in found)
    assert any("does not match the package version" in p for p in found)


def test_the_repository_keyring_is_checked(release_check: ModuleType) -> None:
    """Today the pinned keyring is the development one, so a release must fail."""
    found = release_check.problems(None)
    assert any("DEVELOPMENT" in p for p in found) == Keyring.pinned().development
