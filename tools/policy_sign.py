"""Maintainer tool: policy schema, signing keys and bundle signatures.

    python tools/policy_sign.py schema              # regenerate src/spektri/policy/schema.json
    python tools/policy_sign.py keygen KEYDIR       # new Ed25519 + ML-DSA-65 keys; pins them
    python tools/policy_sign.py sign KEYDIR BUNDLE  # write BUNDLE.minisig and BUNDLE.mldsa65.sig
    python tools/policy_sign.py dev-resign BUNDLE   # throwaway dev keys: re-pin, re-sign (dev only)

Keep KEYDIR offline (hardware token or an encrypted volume). Private keys never enter the repo.
Set SPEKTRI_KEY_PASSPHRASE to encrypt or decrypt the private keys.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from spektri.policy.loader import load_file, parse_bundle  # noqa: E402
from spektri.policy.model import PolicyBundle  # noqa: E402
from spektri.policy.sign import SigningKeys, sign_bundle  # noqa: E402
from spektri.policy.verify import Keyring  # noqa: E402

POLICY_DIR = ROOT / "src" / "spektri" / "policy"
KEYRING = POLICY_DIR / "keys" / "keyring.json"
DEV_NOTE = (
    "DEVELOPMENT KEYS. The private halves were discarded after signing. Before the first "
    "release, the owner runs 'tools/policy_sign.py keygen' on an offline machine and re-signs."
)


def passphrase() -> bytes | None:
    value = os.environ.get("SPEKTRI_KEY_PASSPHRASE")
    return value.encode() if value else None


def write_schema() -> None:
    schema = PolicyBundle.model_json_schema(by_alias=True)
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = "https://github.com/el1tino/spektri/policy/schema.json"
    (POLICY_DIR / "schema.json").write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n")
    print("wrote", POLICY_DIR / "schema.json")


def pin(keys: SigningKeys, development: bool) -> None:
    KEYRING.parent.mkdir(parents=True, exist_ok=True)
    data = keys.keyring_json(development, DEV_NOTE if development else "Release keys.")
    KEYRING.write_text(json.dumps(data, indent=2) + "\n")
    print("pinned public keys in", KEYRING)


def sign(keys: SigningKeys, bundle: Path) -> None:
    version = parse_bundle(bundle.read_bytes()).policy_version
    for path in sign_bundle(bundle, keys, version):
        print("wrote", path)
    loaded = load_file(bundle, Keyring.from_json(KEYRING.read_text()))
    print(f"verified {loaded.version} sha256={loaded.sha256}")


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    command, args = argv[0], argv[1:]
    if command == "schema":
        write_schema()
    elif command == "keygen":
        keys = SigningKeys.generate()
        keys.save(Path(args[0]), passphrase())
        pin(keys, development=False)
    elif command == "sign":
        sign(SigningKeys.load(Path(args[0]), passphrase()), Path(args[1]))
    elif command == "dev-resign":
        keys = SigningKeys.generate()
        pin(keys, development=True)
        with tempfile.TemporaryDirectory():
            sign(keys, Path(args[0]))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
