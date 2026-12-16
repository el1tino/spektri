"""Signed scopes: a DNS record that survives renewals.

A scope's hash changes with every edit, so a ``spektri-scope=<hash>`` record has to be
replaced each time the scope is renewed. Instead, the person who writes scopes (often a
consultant) can sign them with a local Ed25519 key. The domain owner then publishes one
record naming that key, ``spektri-key=ed25519:<key>``: it approves every scope the key
signs for that domain until the owner deletes the record. Dates, targets and exclusions
still come from the signed scope, and every other check still applies.

The private key lives only in Spektri's data directory (``scope-signing.key``, owner-only
permissions) and never leaves it. Ed25519 is used because a post-quantum public key is too
large for a DNS TXT record; the record only gates which targets Spektri itself will touch.
"""

from __future__ import annotations

import base64
import contextlib
import os
import re
import tempfile
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from spektri.core.errors import ScopeFileError, SpektriError
from spektri.core.paths import data_dir
from spektri.core.scope import (
    KEY_PREFIX,
    SIGNATURE_CONTEXT,
    ScopeFile,
    dump_scope,
    load_scope,
)
from spektri.core.textio import file_present, read_text

KEY_FILE = "scope-signing.key"
MAX_VALIDITY_DAYS = 365
# Top-level fields that can be rewritten in place, keeping the file's comments.
_IN_PLACE = ("approver", "ticket", "valid_from", "valid_until", "signing_key", "signature")


def signing_key_path() -> Path:
    return data_dir() / KEY_FILE


def load_or_create_signing_key(path: Path | None = None) -> Ed25519PrivateKey:
    path = path or signing_key_path()
    if not path.exists():
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
        except FileExistsError:
            pass  # another Spektri process created it first: use that one
        else:
            with os.fdopen(fd, "wb") as handle:
                handle.write(pem)
            return key
    try:
        loaded = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except OSError as exc:
        raise SpektriError(f"cannot read the scope signing key {path}: {exc}") from exc
    except (ValueError, TypeError) as exc:
        raise SpektriError(f"{path} is not a valid scope signing key: {exc}") from exc
    if not isinstance(loaded, Ed25519PrivateKey):
        raise SpektriError(f"{path} is not an Ed25519 key")
    return loaded


def public_key_text(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return KEY_PREFIX + base64.b64encode(raw).decode("ascii")


def sign_scope(scope: ScopeFile, key: Ed25519PrivateKey) -> ScopeFile:
    signature = key.sign(SIGNATURE_CONTEXT + scope.canonical_json())
    return scope.model_copy(
        update={
            "signing_key": public_key_text(key),
            "signature": base64.b64encode(signature).decode("ascii"),
        }
    )


def renew_scope(
    scope: ScopeFile,
    *,
    today: date,
    days: int | None = None,
    approver: str | None = None,
    ticket: str | None = None,
) -> ScopeFile:
    """The same scope, valid from today. Without ``days`` it keeps its previous length."""
    if days is None:
        days = min(max((scope.valid_until - scope.valid_from).days, 1), MAX_VALIDITY_DAYS)
    if not 1 <= days <= MAX_VALIDITY_DAYS:
        raise SpektriError(f"--days must be between 1 and {MAX_VALIDITY_DAYS}")
    update: dict[str, Any] = {
        "valid_from": today,
        "valid_until": today + timedelta(days=days),
        "signing_key": None,
        "signature": None,
    }
    if approver is not None:
        update["approver"] = approver.strip()
    if ticket is not None:
        update["ticket"] = ticket.strip()
    return scope.model_copy(update=update)


def write_scope(path: Path, scope: ScopeFile) -> None:
    """Write ``scope`` to ``path``. If only dates, approval or signature changed, only those
    lines are rewritten, so comments in the file survive; otherwise the file is rewritten."""
    text = _edit_in_place(path, scope) or dump_scope(scope)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".scope-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise SpektriError(f"cannot write {path}: {exc.strerror or exc}") from exc


def _edit_in_place(path: Path, scope: ScopeFile) -> str | None:
    if not file_present(path):
        return None
    try:
        text = read_text(path)
        old = load_scope(path)
    except (OSError, ScopeFileError):
        return None
    new_values = scope.model_dump(mode="json")
    old_values = old.model_dump(mode="json")
    changed = {k: v for k, v in new_values.items() if old_values.get(k) != v}
    if any(k not in _IN_PLACE for k in changed):
        return None
    for key, value in changed.items():
        line_re = re.compile(rf"^{key}:[^\n]*\n?", re.MULTILINE)
        if len(line_re.findall(text)) > 1:
            return None
        line = "" if value is None else yaml.safe_dump({key: value}, width=1 << 16)
        found = line_re.search(text)
        if found:
            text = text[: found.start()] + line + text[found.end() :]
        elif line:
            text = (text if text.endswith("\n") or not text else text + "\n") + line
    try:
        if ScopeFile.model_validate(yaml.safe_load(text)) != scope:
            return None
    except (yaml.YAMLError, ValidationError):
        return None
    return text
