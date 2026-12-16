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


@pytest.fixture(scope="module")
def policy_sign() -> ModuleType:
    spec = importlib.util.spec_from_file_location("policy_sign", ROOT / "tools/policy_sign.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["policy_sign"] = module
    spec.loader.exec_module(module)
    return module


def test_signing_refuses_a_bundle_with_windows_line_endings(
    policy_sign: ModuleType, tmp_path: Path
) -> None:
    bundle = next(BUNDLES.glob("spektri-policy-*.yaml"))
    crlf = tmp_path / bundle.name
    crlf.write_bytes(bundle.read_bytes().replace(b"\n", b"\r\n"))
    with pytest.raises(policy_sign.ToolError, match="CRLF") as refused:
        policy_sign.sign(SigningKeys.generate(), crlf)
    assert "git checkout -- src/spektri/policy/bundles" in str(refused.value)  # the fix
    assert not (tmp_path / f"{bundle.name}.minisig").exists()


def test_git_never_converts_line_endings_of_signed_files() -> None:
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    import subprocess

    paths = [str(p.relative_to(ROOT)) for p in BUNDLES.iterdir()]
    paths.append("src/spektri/policy/keys/keyring.json")
    out = subprocess.run(
        ["git", "check-attr", "text", "--", *paths],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    assert out.count(": text: unset") == len(paths), out


def test_keygen_refuses_to_write_keys_inside_the_repository(
    policy_sign: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    keydir = ROOT / "spektri-keys-test"
    assert policy_sign.main(["keygen", str(keydir)]) == 1
    assert "inside the repository" in capsys.readouterr().err
    assert not keydir.exists()
