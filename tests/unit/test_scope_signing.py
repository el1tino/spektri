"""Signed scopes: one DNS record naming the signing key approves every renewal."""

from __future__ import annotations

import datetime as dt
import os
import stat
from pathlib import Path

import pytest

from conftest import AS_OF
from spektri.core.errors import ScopeViolation, SpektriError
from spektri.core.scope import (
    ScopeFile,
    ScopeGuard,
    Targets,
    dump_scope,
    key_record,
    load_scope,
    preferred_records,
    proof_record,
    scope_signer,
)
from spektri.core.scope_signing import (
    load_or_create_signing_key,
    public_key_text,
    renew_scope,
    sign_scope,
    signing_key_path,
    write_scope,
)


def _scope(**changes: object) -> ScopeFile:
    data: dict[str, object] = {
        "name": "acme",
        "approver": "CISO",
        "ticket": "CHG-1",
        "valid_from": AS_OF,
        "valid_until": AS_OF + dt.timedelta(days=30),
        "targets": Targets(hosts=["www.example.eu"], ports=[443]),
    }
    data.update(changes)
    return ScopeFile.model_validate(data)


def _guard(scope: ScopeFile, txt: dict[str, list[str]], today: dt.date = AS_OF) -> ScopeGuard:
    return ScopeGuard(
        scope,
        resolver=lambda host: ["93.184.216.34"],
        txt_resolver=lambda name: txt.get(name, []),
        today=today,
    )


def test_signature_does_not_change_the_scope_hash() -> None:
    key = load_or_create_signing_key()
    scope = _scope()
    signed = sign_scope(scope, key)
    assert signed.sha256() == scope.sha256()
    assert signed.canonical_json() == scope.canonical_json()
    assert scope_signer(signed) == (public_key_text(key), None)
    assert scope_signer(scope) == (None, None)


def test_signing_key_is_created_once_with_owner_only_permissions() -> None:
    first = load_or_create_signing_key()
    second = load_or_create_signing_key()
    assert public_key_text(first) == public_key_text(second)
    path = signing_key_path()
    assert path.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_damaged_signing_key_is_an_error_not_a_new_key(tmp_path: Path) -> None:
    path = tmp_path / "scope-signing.key"
    path.write_text("not a key")
    with pytest.raises(SpektriError, match="not a valid scope signing key"):
        load_or_create_signing_key(path)


def test_key_record_approves_the_signed_scope_and_its_renewals() -> None:
    key = load_or_create_signing_key()
    signed = sign_scope(_scope(), key)
    record = f"spektri-key={public_key_text(key)}"
    txt = {"_spektri-scope.example.eu": [record]}
    assert _guard(signed, txt).authorize("www.example.eu", 443).exposure_hint == "internet"

    later = AS_OF + dt.timedelta(days=200)
    renewed = sign_scope(renew_scope(signed, today=later), key)
    assert renewed.sha256() != signed.sha256()  # a hash record would need replacing
    assert (renewed.valid_from, renewed.valid_until) == (later, later + dt.timedelta(days=30))
    assert _guard(renewed, txt, today=later).authorize("www.example.eu", 443)


def test_key_record_never_approves_an_unsigned_or_edited_scope() -> None:
    key = load_or_create_signing_key()
    txt = {"_spektri-scope.example.eu": [f"spektri-key={public_key_text(key)}"]}
    with pytest.raises(ScopeViolation, match="spektri-scope="):
        _guard(_scope(), txt).authorize("www.example.eu", 443)

    signed = sign_scope(_scope(), key)
    edited = signed.model_copy(update={"valid_until": AS_OF + dt.timedelta(days=300)})
    guard = _guard(edited, txt)
    assert guard.signer is None and guard.signature_problem
    with pytest.raises(ScopeViolation, match="changed after it was signed"):
        guard.authorize("www.example.eu", 443)


def test_only_an_exact_record_for_the_signing_key_counts(tmp_path: Path) -> None:
    key = load_or_create_signing_key()
    signed = sign_scope(_scope(), key)
    text = public_key_text(key)
    other = public_key_text(load_or_create_signing_key(tmp_path / "other.key"))
    for wrong in (
        f"spektri-key={text.lower()}",
        f"spektri-key={text}x",
        text,
        f"spektri-key={other}",
    ):
        with pytest.raises(ScopeViolation, match=r"spektri-key=ed25519:"):
            _guard(signed, {"_spektri-scope.example.eu": [wrong]}).authorize("www.example.eu", 443)


def test_hash_record_still_works_for_a_signed_scope() -> None:
    signed = sign_scope(_scope(), load_or_create_signing_key())
    txt = {"_spektri-scope.www.example.eu": [f"spektri-scope={signed.sha256()}"]}
    assert _guard(signed, txt).authorize("www.example.eu", 443)


def test_preferred_records() -> None:
    scope = _scope()
    assert preferred_records(scope) == [proof_record("www.example.eu", scope.sha256())]
    key = load_or_create_signing_key()
    signed = sign_scope(scope, key)
    assert preferred_records(signed) == [key_record("www.example.eu", public_key_text(key))]
    assert preferred_records(signed)[0].startswith(
        '_spektri-scope.www.example.eu. IN TXT "spektri-key=ed25519:'
    )


def test_renew_keeps_the_length_and_checks_limits() -> None:
    scope = _scope(valid_until=AS_OF + dt.timedelta(days=90))
    renewed = renew_scope(scope, today=AS_OF + dt.timedelta(days=100))
    assert (renewed.valid_until - renewed.valid_from).days == 90
    assert renewed.signature is None and renewed.signing_key is None
    changed = renew_scope(scope, today=AS_OF, days=7, approver=" CTO ", ticket="CHG-2")
    assert (changed.approver, changed.ticket, changed.valid_until) == (
        "CTO",
        "CHG-2",
        AS_OF + dt.timedelta(days=7),
    )
    for bad in (0, 366):
        with pytest.raises(SpektriError, match="--days"):
            renew_scope(scope, today=AS_OF, days=bad)


def test_write_scope_keeps_comments_when_only_dates_and_signature_change(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    original = dump_scope(_scope()) + "# keep this note\n"
    path.write_text(original.replace("targets:", "# the targets the client approved\ntargets:"))
    key = load_or_create_signing_key()

    signed = sign_scope(load_scope(path), key)
    write_scope(path, signed)
    text = path.read_text()
    assert "# the targets the client approved" in text and "# keep this note" in text
    assert load_scope(path) == signed

    renewed = sign_scope(renew_scope(signed, today=AS_OF + dt.timedelta(days=3)), key)
    write_scope(path, renewed)
    assert "# the targets the client approved" in path.read_text()
    assert load_scope(path) == renewed
    assert path.read_text().count("signature:") == 1


def test_write_scope_rewrites_the_file_for_other_changes(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    path.write_text(dump_scope(_scope()) + "# a note\n")
    changed = _scope(name="renamed")
    write_scope(path, changed)
    assert load_scope(path) == changed
    assert "# a note" not in path.read_text()
