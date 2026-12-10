"""Asset context, safe file reading, redaction, DNS resolver config and signing keys."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID

from spektri.core.assets import AssetResolver, dump_assets, load_assets
from spektri.core.dnstxt import system_nameservers
from spektri.core.errors import SpektriError
from spektri.core.models import AssetType, Criticality, Exposure, Upgradability
from spektri.core.redact import RedactionMode, Redactor, load_or_create_key, redact_name
from spektri.core.safeio import FileRefused, PrivateKeyMarker, SafeText, open_readonly
from spektri.policy import minisign
from spektri.policy.sign import SigningKeys, sign_bundle
from spektri.policy.verify import Keyring, verify_bundle

ASSETS = """
version: 1
defaults:
  endpoint: {criticality: high, data_shelf_life_years: 10}
assets:
  - name: Payments API
    match: ["pay.bank.example:443"]
    owner: Payments team
    criticality: critical
    dora_cif: true
  - name: Branch network
    type: appliance
    match: ["10.20.0.0/16"]
  - name: Web estate
    match: ["*.web.example"]
    exposure: internet
"""


def test_assets_match_host_port_cidr_and_wildcard(tmp_path: Path) -> None:
    path = tmp_path / "assets.yaml"
    path.write_text(ASSETS)
    resolver = AssetResolver(load_assets(path))
    pay = resolver.resolve("pay.bank.example", "10.0.0.1", 443)
    assert (pay.name, pay.criticality, pay.dora_cif) == ("Payments API", Criticality.CRITICAL, True)
    assert resolver.resolve("pay.bank.example", "10.0.0.1", 8443).tags == ["auto"]  # other port
    branch = resolver.resolve("fw1", "10.20.3.4", 443)
    assert branch.type is AssetType.APPLIANCE and branch.upgradability is Upgradability.VENDOR
    web = resolver.resolve("shop.web.example", "93.184.216.34", 443)
    assert web.exposure is Exposure.INTERNET
    auto = resolver.resolve("other.lab", "10.9.9.9", 443, "internal")
    assert auto.criticality is Criticality.HIGH and auto.data_shelf_life_years == 10
    assert resolver.resolve("other.lab", "10.9.9.9", 22) is auto  # one asset per host
    assert "Payments API" in dump_assets(load_assets(path))


def test_invalid_assets_file_is_a_clear_error(tmp_path: Path) -> None:
    path = tmp_path / "assets.yaml"
    path.write_text("assets:\n  - name: x\n    criticality: extreme\n")
    with pytest.raises(SpektriError, match="invalid"):
        load_assets(path)
    assert load_assets(None).assets == []
    with pytest.raises(SpektriError, match="cannot read"):
        load_assets(tmp_path / "missing.yaml")  # a mistyped --assets path is not ignored


def test_safe_reader_never_returns_private_key_material(tmp_path: Path) -> None:
    key = tmp_path / "server.key"
    key.write_text("-----BEGIN PRIVATE KEY-----\nMIIEvQ...\n-----END PRIVATE KEY-----\n")
    marker = open_readonly(key)
    assert isinstance(marker, PrivateKeyMarker) and marker.header == "PRIVATE KEY"
    combined = tmp_path / "combined.pem"
    combined.write_text("ssl_protocols TLSv1.2;\n-----BEGIN EC PRIVATE KEY-----\nsecret\n")
    text = open_readonly(combined)
    assert isinstance(text, SafeText) and "secret" not in text.text and "TLSv1.2" in text.text


def test_safe_reader_refuses_links_special_and_large_files(tmp_path: Path) -> None:
    target = tmp_path / "a.conf"
    target.write_text("x")
    link = tmp_path / "link.conf"
    os.symlink(target, link)
    with pytest.raises(FileRefused, match="symbolic"):
        open_readonly(link)
    with pytest.raises(FileRefused, match="regular"):
        open_readonly(tmp_path)
    with pytest.raises(FileRefused, match="declared"):
        open_readonly(target, (".yaml",))
    big = tmp_path / "big.conf"
    with big.open("wb") as fh:
        fh.truncate(6 * 1024 * 1024)
    with pytest.raises(FileRefused, match="5 MB"):
        open_readonly(big)


def test_redaction_modes(tmp_path: Path) -> None:
    standard = Redactor()
    assert standard.location("db.lab:5432") == "db.lab:5432"
    key = load_or_create_key(tmp_path / "k")
    assert (
        load_or_create_key(tmp_path / "k") == key
        and oct((tmp_path / "k").stat().st_mode & 0o777) == "0o600"
    )
    share = Redactor(RedactionMode.SHARE, key)
    loc = share.location("db.lab:5432")
    assert loc.startswith("host-") and loc.endswith(":5432")
    assert share.location("[2001:db8::1]:443").startswith("ip-")
    assert share.location("db.lab:5432") == loc  # stable pseudonyms within one key
    assert "db.lab" not in share.text("connect to db.lab now", ["db.lab"])
    assert share.path("/etc/ssl/x.pem").startswith("path-")
    assert share.person("Maria") != "Maria" and share.person(None) is None
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "Maria Virtanen"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Bank"),
        ]
    )
    assert redact_name(name) == "CN=[redacted], O=Bank"
    host_cn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "www.bank.example")])
    assert redact_name(host_cn) == "CN=www.bank.example"


def test_system_nameservers_reads_resolv_conf(tmp_path: Path) -> None:
    conf = tmp_path / "resolv.conf"
    conf.write_text("# comment\nsearch lab\nnameserver 10.0.0.53\nnameserver fe80::1%eth0\n")
    assert system_nameservers(conf)[0] == "10.0.0.53"
    assert system_nameservers(tmp_path / "missing") == []


def test_signing_keys_round_trip_with_a_passphrase(tmp_path: Path) -> None:
    keys = SigningKeys.generate()
    keys.save(tmp_path / "keys", b"correct horse")
    assert oct((tmp_path / "keys" / "ed25519.pem").stat().st_mode & 0o777) == "0o600"
    loaded = SigningKeys.load(tmp_path / "keys", b"correct horse")
    bundle = tmp_path / "spektri-policy-2027.1.1.yaml"
    bundle.write_text("data")
    ed, ml = sign_bundle(bundle, loaded, "2027.1.1")
    keyring = Keyring.from_json(__import__("json").dumps(keys.keyring_json(development=False)))
    result = verify_bundle(b"data", ed.read_text(), ml.read_text(), keyring)
    assert not result.development_keys and result.comment_fields()["version"] == "2027.1.1"
    with pytest.raises(ValueError):
        SigningKeys.load(tmp_path / "keys", b"wrong")


def test_minisign_public_key_text_round_trip() -> None:
    keys = SigningKeys.generate()
    pub = minisign.MinisignPublicKey(keys.ed25519_key_id, keys.ed25519.public_key())
    again = minisign.MinisignPublicKey.from_text(pub.to_text())
    assert again.key_id_hex == pub.key_id_hex
    with pytest.raises(Exception):  # noqa: B017 - any parse failure is fine here
        minisign.MinisignPublicKey.from_text("not a key")


def test_config_file_saved_by_notepad_with_a_bom_loads(tmp_path: Path) -> None:
    from spektri.core.config import load_settings

    path = tmp_path / "config.yaml"
    path.write_bytes(b"\xef\xbb\xbfkeep_runs: 5\r\n")
    assert load_settings(path).keep_runs == 5
    assert load_settings(tmp_path / "missing.yaml").keep_runs == 20
