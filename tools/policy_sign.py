"""Maintainer tool: policy schema, signing keys and bundle signatures.

    python tools/policy_sign.py check                 # ready for keygen? (ML-DSA, bundles)
    python tools/policy_sign.py schema                # regenerate policy/schema.json
    python tools/policy_sign.py keygen KEYDIR         # release keys: pin them, sign all bundles
    python tools/policy_sign.py sign KEYDIR [BUNDLE]  # sign one bundle, or all built-in ones
    python tools/policy_sign.py dev-resign BUNDLE     # throwaway dev keys (development only)

Keep KEYDIR offline (an encrypted USB drive or volume). Private keys never enter the repo.
The tool asks for a passphrase that encrypts the private keys; SPEKTRI_KEY_PASSPHRASE
supplies it without asking. See RELEASING.md for the release steps.
"""

from __future__ import annotations

import getpass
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
from spektri.policy.verify import Keyring, mldsa_available  # noqa: E402

POLICY_DIR = ROOT / "src" / "spektri" / "policy"
KEYRING = POLICY_DIR / "keys" / "keyring.json"
DEV_NOTE = (
    "DEVELOPMENT KEYS. The private halves were discarded after signing. Before the first "
    "release, the owner runs 'tools/policy_sign.py keygen' on an offline machine and re-signs."
)


KEY_FILES = ("ed25519.pem", "mldsa65.pem", "ed25519.keyid")


class ToolError(Exception):
    """A problem the maintainer can fix; printed without a traceback."""


def passphrase(*, confirm: bool) -> bytes | None:
    """The private-key passphrase from SPEKTRI_KEY_PASSPHRASE, else asked for."""
    value = os.environ.get("SPEKTRI_KEY_PASSPHRASE")
    if value is None:
        if not sys.stdin.isatty():
            raise ToolError("set SPEKTRI_KEY_PASSPHRASE or run the tool in a terminal")
        value = getpass.getpass("Passphrase for the private keys (empty for none): ")
        if confirm and value != getpass.getpass("Same passphrase again: "):
            raise ToolError("the passphrases do not match; nothing was written")
    if not value:
        print("warning: the private keys are not encrypted; keep KEYDIR on an encrypted drive")
        return None
    return value.encode()


def builtin_bundles() -> list[Path]:
    return sorted((POLICY_DIR / "bundles").glob("spektri-policy-*.yaml"))


def require_mldsa() -> None:
    """Fail before asking for a passphrase if this Python cannot make ML-DSA keys."""
    if not mldsa_available():
        raise ToolError(
            "the installed cryptography package has no ML-DSA support; run "
            "'python -m pip install --upgrade cryptography' (46 or newer) and try again"
        )
    try:
        SigningKeys.generate()
    except Exception as exc:  # an OpenSSL build without ML-DSA
        raise ToolError(f"cannot create ML-DSA-65 keys with this Python: {exc}") from exc


def load_keys(keydir: Path) -> SigningKeys:
    missing = [name for name in KEY_FILES if not (keydir / name).is_file()]
    if missing:
        raise ToolError(f"{keydir} has no {', '.join(missing)}; is the key drive attached?")
    try:
        return SigningKeys.load(keydir, passphrase(confirm=False))
    except (TypeError, ValueError) as exc:
        raise ToolError(f"cannot open the private keys in {keydir}: {exc}") from exc


def write_schema() -> None:
    schema = PolicyBundle.model_json_schema(by_alias=True)
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = "https://github.com/el1tino/spektri/policy/schema.json"
    text = json.dumps(schema, indent=2, sort_keys=True) + "\n"
    (POLICY_DIR / "schema.json").write_text(text, encoding="utf-8", newline="\n")
    print("wrote", POLICY_DIR / "schema.json")


def pin(keys: SigningKeys, development: bool) -> None:
    KEYRING.parent.mkdir(parents=True, exist_ok=True)
    data = keys.keyring_json(development, DEV_NOTE if development else "Release keys.")
    KEYRING.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    print("pinned public keys in", KEYRING)


CRLF_FIX = (
    "{name} has Windows line endings (CRLF), so its signature would not match the file "
    "in the repository. Restore it with LF line endings, then run this again:\n"
    "  git pull\n"
    "  Remove-Item src\\spektri\\policy\\bundles\\*, src\\spektri\\policy\\keys\\*\n"
    "  git checkout -- src/spektri/policy/bundles src/spektri/policy/keys"
)


def require_lf(bundle: Path) -> bytes:
    data = bundle.read_bytes()
    if b"\r" in data:
        raise ToolError(CRLF_FIX.format(name=bundle.name))
    return data


def check_bundles() -> None:
    """Every built-in bundle has LF line endings and verifies with the pinned keyring."""
    keyring = Keyring.from_json(KEYRING.read_text(encoding="utf-8"))
    for bundle in builtin_bundles():
        require_lf(bundle)
        try:
            loaded = load_file(bundle, keyring)
        except Exception as exc:
            raise ToolError(f"{bundle.name} does not verify: {exc}") from exc
        print(f"bundle OK: {loaded.version}")


def sign(keys: SigningKeys, bundle: Path) -> None:
    version = parse_bundle(require_lf(bundle)).policy_version
    for path in sign_bundle(bundle, keys, version):
        print("wrote", path)
    loaded = load_file(bundle, Keyring.from_json(KEYRING.read_text(encoding="utf-8")))
    print(f"verified {loaded.version} sha256={loaded.sha256}")


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    command, args = argv[0], argv[1:]
    try:
        if command == "check" and not args:
            require_mldsa()
            print("ML-DSA OK: this Python can create and use the release keys")
            check_bundles()
        elif command == "schema" and not args:
            write_schema()
        elif command == "keygen" and len(args) == 1:
            keydir = Path(args[0])
            if keydir.resolve().is_relative_to(ROOT):
                raise ToolError(
                    f"{keydir} is inside the repository; keep the private keys outside it, "
                    "for example in a folder in your home directory or on a USB drive"
                )
            if any((keydir / name).exists() for name in KEY_FILES):
                raise ToolError(f"{keydir} already holds keys; use an empty directory")
            require_mldsa()
            for bundle in builtin_bundles():
                require_lf(bundle)  # before any key is written
            keys = SigningKeys.generate()
            keys.save(keydir, passphrase(confirm=True))
            print("wrote the private keys to", keydir)
            pin(keys, development=False)
            for bundle in builtin_bundles():
                sign(keys, bundle)
        elif command == "sign" and len(args) in (1, 2):
            keys = load_keys(Path(args[0]))
            for bundle in [Path(args[1])] if len(args) == 2 else builtin_bundles():
                sign(keys, bundle)
        elif command == "dev-resign" and len(args) == 1:
            keys = SigningKeys.generate()
            pin(keys, development=True)
            with tempfile.TemporaryDirectory():
                sign(keys, Path(args[0]))
        else:
            print(__doc__)
            return 2
    except ToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
