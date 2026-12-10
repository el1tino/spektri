"""Maintainer-side policy signing. Not used at scan time.

The release process (``tools/policy_sign.py``) generates the two key pairs once,
pins the public keys in ``keys/keyring.json`` and signs each bundle with both keys.
Private keys never enter the repository.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from spektri.policy import minisign
from spektri.policy.verify import mldsa_sign


@dataclass
class SigningKeys:
    ed25519: Ed25519PrivateKey
    ed25519_key_id: bytes
    mldsa65: Any

    @classmethod
    def generate(cls) -> SigningKeys:
        from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: PLC0415

        return cls(Ed25519PrivateKey.generate(), os.urandom(8), mldsa.MLDSA65PrivateKey.generate())

    def keyring_json(self, development: bool, note: str = "") -> dict[str, Any]:
        ed_pub = minisign.MinisignPublicKey(self.ed25519_key_id, self.ed25519.public_key())
        ml_pub = self.mldsa65.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return {
            "development": development,
            "note": note,
            "ed25519": [{"minisign": ed_pub.to_text()}],
            "mldsa65": [{"public_key": base64.b64encode(ml_pub).decode()}],
        }

    def save(self, directory: Path, passphrase: bytes | None) -> None:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        encryption: serialization.KeySerializationEncryption = (
            serialization.BestAvailableEncryption(passphrase)
            if passphrase
            else serialization.NoEncryption()
        )
        for name, key in (("ed25519.pem", self.ed25519), ("mldsa65.pem", self.mldsa65)):
            pem = key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
            )
            fd = os.open(directory / name, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(pem)
        (directory / "ed25519.keyid").write_text(self.ed25519_key_id.hex(), encoding="ascii")

    @classmethod
    def load(cls, directory: Path, passphrase: bytes | None) -> SigningKeys:
        ed = serialization.load_pem_private_key(
            (directory / "ed25519.pem").read_bytes(), passphrase
        )
        ml = serialization.load_pem_private_key(
            (directory / "mldsa65.pem").read_bytes(), passphrase
        )
        if not isinstance(ed, Ed25519PrivateKey):
            raise ValueError("ed25519.pem is not an Ed25519 key")
        key_id = bytes.fromhex((directory / "ed25519.keyid").read_text().strip())
        return cls(ed, key_id, ml)


def trusted_comment(bundle_path: Path, version: str, when: datetime | None = None) -> str:
    stamp = int((when or datetime.now(UTC)).timestamp())
    return f"timestamp:{stamp} file:{bundle_path.name} version:{version}"


def sign_bundle(bundle_path: Path, keys: SigningKeys, version: str) -> tuple[Path, Path]:
    data = bundle_path.read_bytes()
    comment = trusted_comment(bundle_path, version)
    ed_path = bundle_path.with_name(bundle_path.name + ".minisig")
    ml_path = bundle_path.with_name(bundle_path.name + ".mldsa65.sig")
    # newline="\n": the same bytes on every platform (Windows would write CRLF).
    ed_sig = minisign.sign(data, keys.ed25519, keys.ed25519_key_id, comment)
    ed_path.write_text(ed_sig, encoding="utf-8", newline="\n")
    ml_path.write_text(mldsa_sign(data, keys.mldsa65, comment), encoding="utf-8", newline="\n")
    return ed_path, ml_path
