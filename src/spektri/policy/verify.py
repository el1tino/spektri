"""Dual-signature verification of policy bundles (spec 6.3).

Both signatures are required: Ed25519 in minisign format and ML-DSA-65 (FIPS 204), so
Spektri's own update channel uses hybrid post-quantum signatures. Public keys are
pinned in ``policy/keys/keyring.json`` inside the package.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

from cryptography.exceptions import InvalidSignature

from spektri.core.errors import PolicyVerificationError
from spektri.policy import minisign

MLDSA_CONTEXT = b"spektri-policy-v1"


def mldsa_available() -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401, PLC0415
    except ImportError:
        return False
    return True


def mldsa_key_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16].upper()


def _mldsa_message(data: bytes, trusted_comment: str) -> bytes:
    return data + b"\x00" + trusted_comment.encode("utf-8")


def mldsa_sign(data: bytes, private_key: Any, trusted_comment: str) -> str:
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    signature = private_key.sign(_mldsa_message(data, trusted_comment), MLDSA_CONTEXT)
    return (
        "untrusted comment: spektri ML-DSA-65 signature\n"
        f"key id: {mldsa_key_id(public_raw)}\n"
        f"trusted comment: {trusted_comment}\n"
        f"{base64.b64encode(signature).decode()}\n"
    )


def mldsa_verify(data: bytes, signature_text: str, public_keys: dict[str, bytes]) -> str:
    """Verify an ML-DSA-65 signature file; returns its trusted comment."""
    if not mldsa_available():
        raise PolicyVerificationError(
            "ML-DSA-65 verification needs cryptography with ML-DSA support; "
            "upgrade the 'cryptography' package"
        )
    from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: PLC0415

    lines = signature_text.splitlines()
    if (
        len(lines) < 4
        or not lines[1].startswith("key id: ")
        or not lines[2].startswith("trusted comment: ")
    ):
        raise PolicyVerificationError("malformed ML-DSA-65 signature file")
    key_id = lines[1][len("key id: ") :].strip().upper()
    comment = lines[2][len("trusted comment: ") :]
    if key_id not in public_keys:
        raise PolicyVerificationError(f"ML-DSA-65 key id {key_id} is not pinned")
    try:
        signature = base64.b64decode(lines[3].strip(), validate=True)
    except binascii.Error as exc:
        raise PolicyVerificationError("ML-DSA-65 signature is not base64") from exc
    key = mldsa.MLDSA65PublicKey.from_public_bytes(public_keys[key_id])
    try:
        key.verify(signature, _mldsa_message(data, comment), MLDSA_CONTEXT)
    except InvalidSignature as exc:
        raise PolicyVerificationError("ML-DSA-65 signature is invalid") from exc
    return comment


@dataclass(frozen=True)
class Keyring:
    ed25519: dict[str, minisign.MinisignPublicKey]
    mldsa65: dict[str, bytes]
    development: bool = False
    note: str = ""

    @classmethod
    def from_json(cls, text: str) -> Keyring:
        data = json.loads(text)
        ed = {}
        for entry in data.get("ed25519", []):
            key = minisign.MinisignPublicKey.from_text(entry["minisign"])
            ed[key.key_id_hex] = key
        ml = {}
        for entry in data.get("mldsa65", []):
            raw = base64.b64decode(entry["public_key"])
            ml[mldsa_key_id(raw)] = raw
        if not ed or not ml:
            raise PolicyVerificationError("keyring must pin at least one key of each type")
        return cls(ed, ml, bool(data.get("development", False)), str(data.get("note", "")))

    @classmethod
    def pinned(cls) -> Keyring:
        text = resources.files("spektri.policy").joinpath("keys/keyring.json").read_text("utf-8")
        return cls.from_json(text)


@dataclass(frozen=True)
class Verification:
    trusted_comment: str
    signers: list[str] = field(default_factory=list)
    development_keys: bool = False

    def comment_fields(self) -> dict[str, str]:
        fields: dict[str, str] = {}
        for part in self.trusted_comment.split():
            key, sep, value = part.partition(":")
            if sep:
                fields[key] = value
        return fields


def verify_bundle(data: bytes, ed25519_sig: str, mldsa_sig: str, keyring: Keyring) -> Verification:
    """Require both signatures, over the same bytes, with the same trusted comment."""
    ed_comment = None
    errors = []
    for key in keyring.ed25519.values():
        try:
            ed_comment = minisign.verify(data, ed25519_sig, key)
            ed_signer = f"ed25519:{key.key_id_hex}"
            break
        except PolicyVerificationError as exc:
            errors.append(str(exc))
    if ed_comment is None:
        raise PolicyVerificationError("; ".join(errors) or "no Ed25519 key pinned")
    ml_comment = mldsa_verify(data, mldsa_sig, keyring.mldsa65)
    if ml_comment != ed_comment:
        raise PolicyVerificationError("the two signatures carry different trusted comments")
    ml_key = mldsa_sig.splitlines()[1][len("key id: ") :].strip().upper()
    return Verification(ed_comment, [ed_signer, f"ml-dsa-65:{ml_key}"], keyring.development)
