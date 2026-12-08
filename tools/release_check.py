"""Pre-release checks. Run before tagging a release; CI runs them for every v* tag.

    python tools/release_check.py v0.1.0    # check a release tag
    python tools/release_check.py           # check everything except the tag

Fails if:
- the pinned policy keyring is still the development keyring
  (replace it with 'tools/policy_sign.py keygen' on an offline machine, see RELEASING.md);
- a built-in policy bundle does not verify with the pinned keys, or has expired;
- the tag does not match the package version.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from spektri import __version__  # noqa: E402
from spektri.core.errors import SpektriError  # noqa: E402
from spektri.policy.loader import BUNDLE_PREFIX, load_file  # noqa: E402
from spektri.policy.verify import Keyring  # noqa: E402

POLICY_DIR = ROOT / "src" / "spektri" / "policy"


def problems(
    tag: str | None,
    keyring_path: Path = POLICY_DIR / "keys" / "keyring.json",
    bundle_dir: Path = POLICY_DIR / "bundles",
    version: str = __version__,
) -> list[str]:
    found: list[str] = []
    try:
        keyring = Keyring.from_json(keyring_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, SpektriError) as exc:
        return [f"cannot read the pinned keyring {keyring_path}: {exc}"]
    if keyring.development:
        found.append(
            "the pinned policy keyring is the DEVELOPMENT keyring: generate the release keys "
            "offline with 'tools/policy_sign.py keygen' and re-sign the bundles (RELEASING.md)"
        )

    bundles = sorted(bundle_dir.glob(f"{BUNDLE_PREFIX}*.yaml"))
    if not bundles:
        found.append(f"no policy bundles in {bundle_dir}")
    for bundle in bundles:
        try:
            loaded = load_file(bundle, keyring)
        except (OSError, ValueError, SpektriError) as exc:
            found.append(f"{bundle.name} does not verify with the pinned keys: {exc}")
            continue
        if loaded.expired:
            found.append(f"{bundle.name} has expired; publish a newer bundle")

    if tag is not None and tag.removeprefix("v") != version:
        found.append(f"tag {tag} does not match the package version {version}")
    return found


def main(argv: list[str]) -> int:
    if len(argv) > 1 or (argv and argv[0].startswith("-")):
        print(__doc__)
        return 2
    tag = argv[0] if argv else None
    found = problems(tag)
    for problem in found:
        print(f"release check failed: {problem}")
    if not found:
        print(f"release checks passed{f' for {tag}' if tag else ''}")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
