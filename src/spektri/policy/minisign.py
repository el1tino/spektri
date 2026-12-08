"""Minisign-compatible Ed25519 signatures (https://jedisct1.github.io/minisign/).

Bundles are signed in the prehashed ``ED`` format: Ed25519 over BLAKE2b-512 of the file,
plus a global signature over (signature || trusted comment). The trusted comment
carries the policy version and file name, so a valid signature cannot be moved onto
another bundle. ``minisign -Vm <bundle> -p <key.pub>`` verifies the same files.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from spektri.core.errors import PolicyVerificationError

ALG_PREHASHED = b"ED"
ALG_LEGACY = b"Ed"


@dataclass(frozen=True)
class MinisignPublicKey:
    key_id: bytes  # 8 bytes, little-endian on display
    key: Ed25519PublicKey

    @property
    def key_id_hex(self) -> str:
        return self.key_id[::-1].hex().upper()

    @classmethod
    def from_text(cls, text: str) -> MinisignPublicKey:
        lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
        payload_line = lines[-1]  # the untrusted comment line is optional
        try:
            payload = base64.b64decode(payload_line, validate=True)
        except binascii.Error as exc:
            raise PolicyVerificationError("minisign public key is not base64") from exc
        if len(payload) != 42 or payload[:2] != ALG_LEGACY:
            raise PolicyVerificationError("not a minisign Ed25519 public key")
        return cls(payload[2:10], Ed25519PublicKey.from_public_bytes(payload[10:]))

    def to_text(self) -> str:
        from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

        raw = self.key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        payload = base64.b64encode(ALG_LEGACY + self.key_id + raw).decode()
        return f"untrusted comment: minisign public key {self.key_id_hex}\n{payload}\n"


@dataclass(frozen=True)
class MinisignSignature:
    algorithm: bytes
    key_id: bytes
    signature: bytes
    trusted_comment: str
    global_signature: bytes

    @classmethod
    def from_text(cls, text: str) -> MinisignSignature:
        lines = text.splitlines()
        if len(lines) < 4 or not lines[0].startswith("untrusted comment:"):
            raise PolicyVerificationError("malformed minisign signature file")
        if not lines[2].startswith("trusted comment: "):
            raise PolicyVerificationError("minisign signature lacks a trusted comment")
        try:
            sig = base64.b64decode(lines[1].strip(), validate=True)
            global_sig = base64.b64decode(lines[3].strip(), validate=True)
        except binascii.Error as exc:
            raise PolicyVerificationError("minisign signature is not base64") from exc
        if len(sig) != 74 or len(global_sig) != 64:
            raise PolicyVerificationError("minisign signature has the wrong length")
        return cls(sig[:2], sig[2:10], sig[10:], lines[2][len("trusted comment: ") :], global_sig)


def sign(
    data: bytes,
    private_key: Ed25519PrivateKey,
    key_id: bytes,
    trusted_comment: str,
    untrusted_comment: str = "signature from spektri policy key",
) -> str:
    if "\n" in trusted_comment or "\n" in untrusted_comment:
        raise ValueError("comments must be single lines")
    digest = hashlib.blake2b(data, digest_size=64).digest()
    signature = private_key.sign(digest)
    global_sig = private_key.sign(signature + trusted_comment.encode("utf-8"))
    sig_line = base64.b64encode(ALG_PREHASHED + key_id + signature).decode()
    return (
        f"untrusted comment: {untrusted_comment}\n{sig_line}\n"
        f"trusted comment: {trusted_comment}\n{base64.b64encode(global_sig).decode()}\n"
    )


def verify(data: bytes, signature_text: str, public_key: MinisignPublicKey) -> str:
    """Verify and return the trusted comment. Raises PolicyVerificationError."""
    sig = MinisignSignature.from_text(signature_text)
    if sig.key_id != public_key.key_id:
        raise PolicyVerificationError(
            f"signature key id {sig.key_id[::-1].hex().upper()} is not the pinned key "
            f"{public_key.key_id_hex}"
        )
    if sig.algorithm == ALG_PREHASHED:
        message = hashlib.blake2b(data, digest_size=64).digest()
    elif sig.algorithm == ALG_LEGACY:
        message = data
    else:
        raise PolicyVerificationError("unknown minisign signature algorithm")
    try:
        public_key.key.verify(sig.signature, message)
        public_key.key.verify(
            sig.global_signature, sig.signature + sig.trusted_comment.encode("utf-8")
        )
    except InvalidSignature as exc:
        raise PolicyVerificationError("Ed25519 (minisign) signature is invalid") from exc
    return sig.trusted_comment
