"""Load, verify and install policy bundles (spec 6.1, 6.3).

* Every bundle is verified with both pinned keys before it is parsed.
* It is then checked against ``schema.json`` and the Pydantic model.
* Rollback protection: an import must be newer than both the built-in and the
  installed bundle. Expired bundles are refused for import unless allowed explicitly,
  and trigger a warning when used.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

import jsonschema
import yaml
from pydantic import ValidationError

from spektri.core.errors import PolicyError, PolicyVerificationError
from spektri.core.textio import read_text
from spektri.policy.model import LocalOverrides, PolicyBundle, version_tuple
from spektri.policy.verify import Keyring, Verification, verify_bundle

MAX_BUNDLE_BYTES = 2 * 1024 * 1024
BUNDLE_PREFIX = "spektri-policy-"


@dataclass
class LoadedPolicy:
    bundle: PolicyBundle
    sha256: str
    origin: str  # "built-in" or the installed path
    verification: Verification
    warnings: list[str] = field(default_factory=list)

    @property
    def version(self) -> str:
        return self.bundle.policy_version

    @property
    def expired(self) -> bool:
        return self.bundle.expires_at < datetime.now(UTC)


def schema() -> dict[str, Any]:
    text = resources.files("spektri.policy").joinpath("schema.json").read_text("utf-8")
    result: dict[str, Any] = json.loads(text)
    return result


def parse_bundle(data: bytes) -> PolicyBundle:
    """Validate an (already verified) bundle against the schema and the model."""
    try:
        raw = yaml.safe_load(data)
    except yaml.YAMLError as exc:
        raise PolicyError(f"policy bundle is not valid YAML: {exc}") from exc
    # YAML dates become date/datetime objects; the JSON schema sees their ISO strings.
    as_json = json.loads(json.dumps(raw, default=lambda o: o.isoformat()))
    try:
        jsonschema.validate(as_json, schema())
    except jsonschema.ValidationError as exc:
        location = "/".join(str(p) for p in exc.absolute_path)
        raise PolicyError(f"policy bundle fails the schema at {location}: {exc.message}") from exc
    try:
        bundle = PolicyBundle.model_validate(raw)
    except ValidationError as exc:
        raise PolicyError(f"policy bundle is invalid:\n{exc}") from exc
    problems = bundle.check_references()
    if problems:
        raise PolicyError("policy bundle has broken references:\n  " + "\n  ".join(problems))
    return bundle


def _read_triplet(bundle: Path | Traversable) -> tuple[bytes, str, str]:
    name = bundle.name
    parent = bundle.parent if isinstance(bundle, Path) else None
    if parent is None:  # Traversable from importlib.resources
        raise PolicyError("internal: use _builtin_triplet for packaged bundles")
    data = bundle.read_bytes()
    if len(data) > MAX_BUNDLE_BYTES:
        raise PolicyError(f"{name} is larger than 2 MB")
    try:
        ed = (parent / f"{name}.minisig").read_text("utf-8")
        ml = (parent / f"{name}.mldsa65.sig").read_text("utf-8")
    except FileNotFoundError as exc:
        raise PolicyVerificationError(
            f"{name}: both signatures are required (.minisig and .mldsa65.sig): {exc.filename}"
        ) from exc
    return data, ed, ml


def verify_and_parse(
    data: bytes,
    ed_sig: str,
    ml_sig: str,
    file_name: str,
    keyring: Keyring | None = None,
    origin: str = "",
) -> LoadedPolicy:
    verification = verify_bundle(data, ed_sig, ml_sig, keyring or Keyring.pinned())
    bundle = parse_bundle(data)
    fields = verification.comment_fields()
    if fields.get("version") != bundle.policy_version:
        raise PolicyVerificationError(
            f"signed version {fields.get('version')!r} does not match the bundle's "
            f"policy_version {bundle.policy_version!r}"
        )
    if fields.get("file") not in (None, file_name):
        raise PolicyVerificationError(
            f"signature was made for {fields.get('file')}, not {file_name}"
        )
    if file_name != f"{BUNDLE_PREFIX}{bundle.policy_version}.yaml":
        raise PolicyVerificationError(f"{file_name} does not match version {bundle.policy_version}")
    loaded = LoadedPolicy(bundle, hashlib.sha256(data).hexdigest(), origin, verification)
    if verification.development_keys:
        loaded.warnings.append(
            "policy is signed with DEVELOPMENT keys; release builds must pin the owner's keys"
        )
    if loaded.expired:
        loaded.warnings.append(
            f"policy {bundle.policy_version} expired on {bundle.expires_at.date()}; "
            "run 'spektri policy update' or import a newer bundle"
        )
    return loaded


def load_file(path: Path, keyring: Keyring | None = None) -> LoadedPolicy:
    data, ed, ml = _read_triplet(path)
    return verify_and_parse(data, ed, ml, path.name, keyring, str(path))


def builtin_policy(keyring: Keyring | None = None) -> LoadedPolicy:
    folder = resources.files("spektri.policy").joinpath("bundles")
    bundles = sorted(
        (
            e
            for e in folder.iterdir()
            if e.name.startswith(BUNDLE_PREFIX) and e.name.endswith(".yaml")
        ),
        key=lambda e: version_tuple(e.name[len(BUNDLE_PREFIX) : -len(".yaml")]),
    )
    if not bundles:
        raise PolicyError("no built-in policy bundle found in the package")
    entry = bundles[-1]
    data = entry.read_bytes()
    ed = folder.joinpath(entry.name + ".minisig").read_text("utf-8")
    ml = folder.joinpath(entry.name + ".mldsa65.sig").read_text("utf-8")
    return verify_and_parse(data, ed, ml, entry.name, keyring, "built-in")


def installed_policy(directory: Path, keyring: Keyring | None = None) -> LoadedPolicy | None:
    candidates = sorted(
        directory.glob(f"{BUNDLE_PREFIX}*.yaml"),
        key=lambda p: version_tuple(p.stem[len(BUNDLE_PREFIX) :]),
    )
    for path in reversed(candidates):
        try:
            return load_file(path, keyring)
        except (PolicyError, ValueError):
            continue  # a tampered installed bundle is skipped, never used
    return None


def current_policy(
    installed_dir: Path | None = None, keyring: Keyring | None = None
) -> LoadedPolicy:
    """The newest bundle that verifies: installed if newer than built-in."""
    builtin = builtin_policy(keyring)
    if installed_dir is None:
        return builtin
    installed = installed_policy(installed_dir, keyring)
    if installed and version_tuple(installed.version) > version_tuple(builtin.version):
        return installed
    return builtin


def import_bundle(
    path: Path, installed_dir: Path, *, allow_expired: bool = False, keyring: Keyring | None = None
) -> LoadedPolicy:
    """Verify a bundle (air-gapped import or downloaded update) and install it."""
    loaded = load_file(path, keyring)
    current = current_policy(installed_dir, keyring)
    if version_tuple(loaded.version) <= version_tuple(current.version):
        raise PolicyVerificationError(
            f"rollback refused: {loaded.version} is not newer than the active policy "
            f"{current.version}"
        )
    if loaded.expired and not allow_expired:
        raise PolicyVerificationError(
            f"policy {loaded.version} expired on {loaded.bundle.expires_at.date()}; "
            "use --allow-expired only for an air-gapped site that knowingly accepts it"
        )
    installed_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    for suffix in ("", ".minisig", ".mldsa65.sig"):
        shutil.copyfile(path.with_name(path.name + suffix), installed_dir / (path.name + suffix))
    loaded.origin = str(installed_dir / path.name)
    return loaded


def load_local_overrides(path: Path | None) -> LocalOverrides | None:
    """Load policy.local.yaml. A missing file given by name is an error: silently
    dropping the operator's stricter rules would weaken the policy."""
    if path is None:
        return None
    try:
        data = yaml.safe_load(read_text(path)) or {}
        return LocalOverrides.model_validate(data)
    except OSError as exc:
        raise PolicyError(f"cannot read {path}: {exc}") from exc
    except (yaml.YAMLError, ValidationError) as exc:
        raise PolicyError(f"{path} is invalid:\n{exc}") from exc
