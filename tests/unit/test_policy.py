"""Signed policy bundles: verification, rollback, expiry, overrides, normalisation."""

from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path

import pytest

from conftest import AS_OF
from spektri.core.errors import PolicyError, PolicyVerificationError
from spektri.core.models import Asset, Criticality, Exposure, Observation, Role, Upgradability
from spektri.policy.effective import EffectivePolicy
from spektri.policy.loader import (
    LoadedPolicy,
    builtin_policy,
    import_bundle,
    load_file,
    parse_bundle,
)
from spektri.policy.model import LocalOverrides
from spektri.policy.sign import SigningKeys, sign_bundle
from spektri.policy.verify import Keyring
from spektri.risk.engine import RiskEngine

BUILTIN = (
    files("spektri.policy").joinpath("bundles/spektri-policy-2026.12.1.yaml").read_text("utf-8")
)


@pytest.fixture(scope="module")
def keys() -> SigningKeys:
    return SigningKeys.generate()


@pytest.fixture(scope="module")
def keyring(keys: SigningKeys) -> Keyring:
    """The pinned development keys plus a test key, as a release keyring might hold two."""
    pinned = json.loads(files("spektri.policy").joinpath("keys/keyring.json").read_text("utf-8"))
    test = keys.keyring_json(development=True)
    combined = {
        "development": True,
        "ed25519": pinned["ed25519"] + test["ed25519"],
        "mldsa65": pinned["mldsa65"] + test["mldsa65"],
    }
    return Keyring.from_json(json.dumps(combined))


def make_bundle(
    directory: Path,
    keys: SigningKeys,
    version: str = "2026.12.2",
    edits: dict[str, str] | None = None,
) -> Path:
    text = BUILTIN.replace('policy_version: "2026.12.1"', f'policy_version: "{version}"', 1)
    for old, new in (edits or {}).items():
        assert old in text, old
        text = text.replace(old, new, 1)
    path = directory / f"spektri-policy-{version}.yaml"
    path.write_text(text, encoding="utf-8")
    sign_bundle(path, keys, version)
    return path


def test_builtin_policy_verifies_with_both_signatures(loaded_policy: LoadedPolicy) -> None:
    assert loaded_policy.version == "2026.12.1"
    assert len(loaded_policy.verification.signers) == 2
    assert any(s.startswith("ml-dsa-65:") for s in loaded_policy.verification.signers)
    # The warning follows the pinned keyring, so this holds before and after the release keys.
    warned = any("DEVELOPMENT" in w for w in loaded_policy.warnings)
    assert warned == Keyring.pinned().development


def test_bundle_signed_by_an_unpinned_key_is_rejected(tmp_path: Path, keys: SigningKeys) -> None:
    path = make_bundle(tmp_path, keys)
    with pytest.raises(PolicyVerificationError):
        load_file(path)  # the pinned keyring does not know the test key


def test_tampered_bundle_is_rejected(tmp_path: Path, keys: SigningKeys, keyring: Keyring) -> None:
    path = make_bundle(tmp_path, keys)
    assert load_file(path, keyring).version == "2026.12.2"
    path.write_text(path.read_text().replace("status: deprecated", "status: approved", 1))
    with pytest.raises(PolicyVerificationError):
        load_file(path, keyring)


def test_both_signatures_are_required(tmp_path: Path, keys: SigningKeys, keyring: Keyring) -> None:
    path = make_bundle(tmp_path, keys)
    ml_sig = path.with_name(path.name + ".mldsa65.sig")
    good = ml_sig.read_text()
    ml_sig.unlink()
    with pytest.raises(PolicyError):
        load_file(path, keyring)
    # A valid Ed25519 signature next to an ML-DSA signature from an unknown key fails too.
    (tmp_path / "other").mkdir()
    foreign = make_bundle(tmp_path / "other", SigningKeys.generate())
    ml_sig.write_text(foreign.with_name(foreign.name + ".mldsa65.sig").read_text())
    with pytest.raises(PolicyVerificationError):
        load_file(path, keyring)
    ml_sig.write_text(good)
    assert load_file(path, keyring).version == "2026.12.2"


def test_signature_for_another_version_is_rejected(
    tmp_path: Path, keys: SigningKeys, keyring: Keyring
) -> None:
    path = make_bundle(tmp_path, keys, "2026.12.3")
    renamed = tmp_path / "spektri-policy-2026.12.4.yaml"
    renamed.write_text(path.read_text().replace('"2026.12.3"', '"2026.12.4"', 1))
    for suffix in (".minisig", ".mldsa65.sig"):
        renamed.with_name(renamed.name + suffix).write_text(
            path.with_name(path.name + suffix).read_text()
        )
    with pytest.raises(PolicyVerificationError):
        load_file(renamed, keyring)


def test_rollback_is_refused(tmp_path: Path, keys: SigningKeys, keyring: Keyring) -> None:
    installed = tmp_path / "installed"
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    newer = make_bundle(tmp_path / "a", keys, "2026.12.5")
    older = make_bundle(tmp_path / "b", keys, "2026.12.2")
    assert import_bundle(newer, installed, keyring=keyring).version == "2026.12.5"
    with pytest.raises(PolicyVerificationError, match="rollback"):
        import_bundle(older, installed, keyring=keyring)
    with pytest.raises(PolicyVerificationError, match="rollback"):
        import_bundle(newer, installed, keyring=keyring)  # the same version again


def test_expired_bundle_needs_explicit_override(
    tmp_path: Path, keys: SigningKeys, keyring: Keyring
) -> None:
    edits = {
        "issued_at: 2026-12-08T00:00:00Z": "issued_at: 2025-01-01T00:00:00Z",
        "expires_at: 2027-04-07T00:00:00Z": "expires_at: 2025-05-01T00:00:00Z",
    }
    path = make_bundle(tmp_path, keys, "2026.12.6", edits)
    loaded = load_file(path, keyring)
    assert loaded.expired and any("expired" in w for w in loaded.warnings)
    with pytest.raises(PolicyVerificationError, match="expired"):
        import_bundle(path, tmp_path / "inst", keyring=keyring)
    assert import_bundle(path, tmp_path / "inst", keyring=keyring, allow_expired=True).expired


def test_schema_rejects_malformed_bundles() -> None:
    with pytest.raises(PolicyError):
        parse_bundle(BUILTIN.replace("schema_version: 1", "schema_version: one", 1).encode())
    with pytest.raises(PolicyError):
        parse_bundle(
            BUILTIN.replace("remediation: REM-TLS-HYBRID", "remediation: REM-MISSING", 1).encode()
        )


def test_local_overrides_may_only_tighten(loaded_policy: LoadedPolicy) -> None:
    bundle = loaded_policy.bundle
    stricter = EffectivePolicy(
        bundle, [], LocalOverrides(status_overrides={"x25519": "disallowed"})
    )
    assert stricter.status("x25519") == "disallowed"
    with pytest.raises(PolicyError, match="stricter"):
        EffectivePolicy(bundle, [], LocalOverrides(status_overrides={"x25519": "approved"}))
    with pytest.raises(PolicyError):
        EffectivePolicy(bundle, ["no-such-profile"])


def test_profiles_only_tighten_status(loaded_policy: LoadedPolicy) -> None:
    base = EffectivePolicy(loaded_policy.bundle)
    for profile in loaded_policy.bundle.profiles:
        overlay = EffectivePolicy(loaded_policy.bundle, [profile.id])
        from spektri.policy.model import STATUS_RANK

        for alg in loaded_policy.bundle.algorithms:
            assert STATUS_RANK[overlay.status(alg.id)] >= STATUS_RANK[base.status(alg.id)]


@pytest.mark.parametrize(
    ("raw", "params", "expected"),
    [
        ("prime256v1", {}, "ec-p256"),
        ("X25519MLKEM768", {}, "x25519mlkem768"),
        ("mlkem768x25519-sha256", {}, "x25519mlkem768"),
        ("TLS_RSA_WITH_AES_128_GCM_SHA256", {}, "tls-suite-static-rsa"),
        ("rsa", {"key_bits": 1024}, "rsa-weak"),
        ("rsa", {"key_bits": 2048}, "rsa"),
        ("no-such-algorithm", {}, None),
    ],
)
def test_normaliser_maps_names_to_policy_ids(
    effective: EffectivePolicy, raw: str, params: dict[str, int], expected: str | None
) -> None:
    alg = effective.normalise(raw, params)
    assert (alg.id if alg else None) == expected


def _p256_ca_priority(loaded: LoadedPolicy) -> str:
    obs = Observation(
        run_id="r",
        collector="tls",
        location="ca.lab:443",
        host="ca.lab",
        port=443,
        protocol="tls",
        role=Role.CERTIFICATE,
        raw_name="secp256r1",
        asset_id="a",
        params={
            "curve": "secp256r1",
            "is_ca": True,
            "position": 1,
            "not_after": "2031-01-01",
            "fingerprint_sha256": "cd" * 32,
        },
    )
    asset = Asset(
        id="a",
        name="a",
        criticality=Criticality.MEDIUM,
        exposure=Exposure.INTERNAL,
        upgradability=Upgradability.CONFIG,
    )
    result = RiskEngine(EffectivePolicy(loaded.bundle), AS_OF).run([obs], {"a": asset})
    return next(f.priority.value for f in result.findings if f.rule_id == "SPK-PKI-001")


def test_yaml_change_alters_findings_without_code_change(
    tmp_path: Path, keys: SigningKeys, keyring: Keyring
) -> None:
    assert _p256_ca_priority(builtin_policy()) == "P1"  # hard deadline 2027-03-15 is < 180 days
    moved = {
        "  - id: chrome-p256-ca-distrust\n    date: 2027-03-15": "  - id: chrome-p256-ca-distrust\n    date: 2029-03-15"
    }
    path = make_bundle(tmp_path, keys, "2026.12.7", moved)
    assert _p256_ca_priority(load_file(path, keyring)) != "P1"
