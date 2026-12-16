"""Guided mode, export and assessment packs: what a client does with a double-click."""

from __future__ import annotations

import datetime as dt
import io
import json
import stat
import sys
import zipfile
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from spektri.cli import app as app_module
from spektri.cli import common, guided
from spektri.cli.app import app
from spektri.cli.pack import PACK_FILE, PackInfo, bundled_program, find_program
from spektri.core.scope import load_scope, scope_signer
from support import PKI, TLSServer, running, tls_context, write_scope

runner = CliRunner()


def cli(*args: str, input: str | None = None) -> tuple[int, str]:
    """Run the CLI; the output comes back with the console's line wrapping undone."""
    result = runner.invoke(app, ["--allow-root", *args], input=input, catch_exceptions=False)
    return result.exit_code, " ".join(result.output.split())


@pytest.fixture(autouse=True)
def quiet_desktop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(guided.NO_BROWSER_ENV, "1")
    monkeypatch.setenv(guided.PAUSE_ENV, "0")


def _scope(directory: Path, port: int) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    code, out = cli(
        "init", "--dir", str(directory), "-y", "--no-scan", "--approver", "CISO",
        "--ticket", "CHG-7", "--target", "127.0.0.2", "--port", str(port),
    )  # fmt: skip
    assert code == 0, out
    return directory / "scope.yaml"


def _fake_release(tmp_path: Path) -> Path:
    """A release zip shaped like the ones the release workflow builds."""
    archive = tmp_path / "spektri-0.1.0-linux-x64.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        exe = zipfile.ZipInfo("spektri-0.1.0-linux-x64/spektri")
        exe.create_system = 3
        exe.external_attr = (stat.S_IFREG | 0o755) << 16
        zf.writestr(exe, b"#!/bin/sh\necho fake\n")
        zf.writestr("spektri-0.1.0-linux-x64/_internal/base_library.zip", b"lib")
    return archive


@pytest.mark.network
def test_export_zip_hides_hosts_by_default(
    tmp_path: Path, pki_p256: PKI, monkeypatch: pytest.MonkeyPatch
) -> None:
    tls = TLSServer(host="127.0.0.2", context=tls_context(pki_p256))
    with running(tls):
        scope = _scope(tmp_path / "s", tls.port)
        assert cli("scan", "network", "--scope", str(scope))[0] == 0
    monkeypatch.chdir(tmp_path)
    code, out = cli("export")
    assert code == 0, out
    [shared] = list(tmp_path.glob("spektri-results-*.zip"))
    with zipfile.ZipFile(shared) as zf:
        assert sorted(zf.namelist()) == [
            "MANIFEST.json",
            "README.txt",
            "report.html",
            "report.json",
        ]
        manifest = json.loads(zf.read("MANIFEST.json"))
        assert manifest["redaction"] == "share"
        for name, digest in manifest["files"].items():
            import hashlib

            assert hashlib.sha256(zf.read(name)).hexdigest() == digest
        for name in zf.namelist():
            assert b"127.0.0.2" not in zf.read(name), name
            assert b"CISO" not in zf.read(name), name
    code, out = cli("export", "--redact", "standard", "-o", str(tmp_path / "full.zip"))
    assert code == 0, out
    with zipfile.ZipFile(tmp_path / "full.zip") as zf:
        assert b"127.0.0.2" in zf.read("report.json")
    code, out = cli("audit", "show")
    assert "report.export" in out


def test_export_without_a_scan_says_what_to_do() -> None:
    code, out = cli("export")
    assert code == 2 and "run 'spektri scan network' first" in out


@pytest.mark.network
def test_pack_then_double_click_scans_and_writes_results_to_send(
    tmp_path: Path, pki_p256: PKI, monkeypatch: pytest.MonkeyPatch
) -> None:
    tls = TLSServer(host="127.0.0.2", context=tls_context(pki_p256))
    with running(tls):
        source = tmp_path / "acme"
        scope = _scope(source, tls.port)
        out_zip = tmp_path / "acme-pack.zip"
        code, out = cli(
            "pack", "--dir", str(source), "--client", "Acme Oy",
            "--consultant", "Daniel <d@example.com>", "--program", str(_fake_release(tmp_path)),
            "-o", str(out_zip),
        )  # fmt: skip
        assert code == 0, out
        assert "1 service in scope" in out and "spektri/spektri" in out

        with zipfile.ZipFile(out_zip) as zf:
            names = set(zf.namelist())
            top = "Acme-Oy-spektri/"
            for name in (
                "Run Spektri.cmd", "Run Spektri.command", "README.txt",
                "NOTE-FOR-SECURITY-TEAM.txt", "scope.yaml", "assets.yaml", PACK_FILE,
                "spektri/spektri", "spektri/_internal/base_library.zip",
            ):  # fmt: skip
                assert top + name in names, name
            cmd = zf.read(top + "Run Spektri.cmd")
            assert b"\r\n" in cmd and b"\n" not in cmd.replace(b"\r\n", b"")
            mode = zf.getinfo(top + "Run Spektri.command").external_attr >> 16
            assert mode & 0o111
            assert zf.getinfo(top + "spektri/spektri").external_attr >> 16 & 0o111
            assert zf.read(top + "scope.yaml") == scope.read_bytes()  # the hash stays valid
            note = zf.read(top + "NOTE-FOR-SECURITY-TEAM.txt").decode()
            assert "127.0.0.2" in note and str(tls.port) in note and "CHG-7" in note
            info = PackInfo.model_validate(yaml.safe_load(zf.read(top + PACK_FILE)))
            assert info.client == "Acme Oy" and info.redaction.value == "share"
            zf.extractall(tmp_path / "client")

        client = tmp_path / "client" / "Acme-Oy-spektri"
        monkeypatch.setenv("SPEKTRI_HOME", str(client / "data"))
        code, out = cli("start", "--dir", str(client), input="y\n")
        assert code == 0, out
    assert "Assessment for Acme Oy" in out and "Send this file to Daniel" in out
    [report] = list((client / "reports").glob("spektri-report-*.html"))
    assert "127.0.0.2" in report.read_text()  # the client's own report is complete
    [results] = list(client.glob("spektri-results-*.zip"))
    with zipfile.ZipFile(results) as zf:
        assert b"127.0.0.2" not in zf.read("report.json")
    assert (client / "data" / "spektri.db").is_file()  # everything stays in the folder


@pytest.mark.network
def test_start_without_a_scope_walks_through_setup(tmp_path: Path, pki_p256: PKI) -> None:
    tls = TLSServer(host="127.0.0.2", context=tls_context(pki_p256))
    with running(tls):
        answers = ["1", "", "127.0.0.2", str(tls.port), "CISO", "CHG-1", "", "", "y"]
        code, out = cli("start", "--dir", str(tmp_path), input="\n".join(answers) + "\n")
    assert code == 0, out
    assert (tmp_path / "scope.yaml").is_file()
    assert list((tmp_path / "reports").glob("*.html"))
    assert "spektri export" in out and "Next: spektri scan" not in out


def test_start_with_an_expired_pack_scope_says_who_to_ask(tmp_path: Path) -> None:
    write_scope(tmp_path / "scope.yaml", ["127.0.0.2:443"], valid_from=dt.date(2020, 1, 1), days=5)
    info = PackInfo(
        client="Acme",
        consultant="Daniel",
        created=dt.date(2020, 1, 1),
        spektri_version="0.1.0",
        scope_sha256="0" * 64,
    )
    (tmp_path / PACK_FILE).write_text(yaml.safe_dump(info.model_dump(mode="json")))
    code, out = cli("start", "--dir", str(tmp_path))
    assert code == 3
    assert "expired" in out and "ask Daniel for a renewed pack" in out


def test_start_declined_does_nothing(tmp_path: Path) -> None:
    code, out = cli("start", "--dir", str(tmp_path), input="n\n3\n")
    assert code == 0 and "There is no scope file" in out and "Type 1, 2 or 3" in out
    assert not (tmp_path / "scope.yaml").exists()


def test_a_cancelled_prompt_is_an_error_not_findings(tmp_path: Path) -> None:
    # Ctrl+C at a prompt, or input that ends, must not exit 1 ("findings" to a CI gate).
    for args in (["start", "--dir", str(tmp_path)], ["init", "--dir", str(tmp_path)]):
        code, out = cli(*args, input="")
        assert code == 2 and "cancelled" in out, (args, out)
    assert not (tmp_path / "scope.yaml").exists()


def test_start_menu_prepares_a_client_pack(tmp_path: Path) -> None:
    answers = ["2", "Acme Oy", "Dana <dana@example.com>", "", "www.acme.example", "",
               "CISO", "ENG-1", "", "", ""]  # fmt: skip
    code, out = cli("start", "--dir", str(tmp_path), input="\n".join(answers) + "\n")
    assert code == 0, out
    assert (tmp_path / "Acme-Oy" / "scope.yaml").is_file()
    assert (tmp_path / "Acme-Oy-spektri.zip").is_file()
    assert '_spektri-scope.www.acme.example. IN TXT "spektri-key=ed25519:' in out
    assert common.settings().consultant == "Dana <dana@example.com>"


def test_new_client_builds_a_signed_pack_in_one_step(tmp_path: Path) -> None:
    release = _fake_release(tmp_path)
    code, out = cli(
        "new-client", "-y", "--dir", str(tmp_path), "--client", "Acme Oy",
        "--consultant", "Dana <dana@example.com>", "--target", "www.acme.example",
        "--target", "10.1.2.3", "--approver", "CISO", "--ticket", "ENG-1",
        "--program", str(release), "--profile", "nis2",
    )  # fmt: skip
    assert code == 0, out
    folder = tmp_path / "Acme-Oy"
    scope = load_scope(folder / "scope.yaml")
    signer, problem = scope_signer(scope)
    assert signer and problem is None and scope.name == "Acme Oy"
    record = f'_spektri-scope.www.acme.example. IN TXT "spektri-key={signer}"'
    assert record in out and "stay valid when you renew" in out
    with zipfile.ZipFile(tmp_path / "Acme-Oy-spektri.zip") as zf:
        readme = zf.read("Acme-Oy-spektri/README.txt").decode()
        assert record in readme and "Dana <dana@example.com>'s Spektri key" in readme
        assert zf.read("Acme-Oy-spektri/scope.yaml") == (folder / "scope.yaml").read_bytes()
        assert "Acme-Oy-spektri/spektri/spektri" in zf.namelist()
    # The global profile choice is left alone; the consultant is remembered.
    assert info_profiles(tmp_path / "Acme-Oy-spektri.zip") == ["nis2"]
    assert common.settings().policy.profiles == ["eu-baseline"]
    assert common.settings().consultant == "Dana <dana@example.com>"

    # The same client twice: refused, with the renewal commands.
    code, out = cli("new-client", "-y", "--dir", str(tmp_path), "--client", "Acme Oy",
                    "--target", "10.1.2.3", "--approver", "CISO", "--ticket", "ENG-2")  # fmt: skip
    assert code == 2 and "already exists" in out and "spektri scope renew" in out

    # Renewal: new dates, same DNS record, and pack rebuilds with the remembered names.
    code, out = cli("scope", "renew", "--scope", str(folder / "scope.yaml"), "--days", "10")
    assert code == 0, out
    assert "nothing to change" in out and f"spektri pack --dir {folder}" in out
    renewed = load_scope(folder / "scope.yaml")
    assert scope_signer(renewed)[0] == signer
    assert renewed.valid_until == dt.date.today() + dt.timedelta(days=10)
    code, out = cli("pack", "--dir", str(folder), "-o", str(tmp_path / "again.zip"))
    assert code == 0, out
    with zipfile.ZipFile(tmp_path / "again.zip") as zf:
        info = PackInfo.model_validate(yaml.safe_load(zf.read("Acme-Oy-spektri/" + PACK_FILE)))
    assert (info.client, info.consultant) == ("Acme Oy", "Dana <dana@example.com>")


def info_profiles(pack: Path) -> list[str]:
    with zipfile.ZipFile(pack) as zf:
        name = next(n for n in zf.namelist() if n.endswith("/" + PACK_FILE))
        return PackInfo.model_validate(yaml.safe_load(zf.read(name))).profiles


def test_a_release_build_packs_only_its_own_program_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = tmp_path / "spektri-0.1.0-linux-x64"
    (release / "_internal").mkdir(parents=True)
    (release / "spektri").write_bytes(b"#!/bin/sh\n")
    (release / "_internal" / "base_library.zip").write_bytes(b"lib")
    (release / "LICENSE").write_text("Apache-2.0")
    # What a double-click in the program's folder leaves behind must stay out of packs.
    (release / "reports").mkdir()
    (release / "reports" / "old.html").write_text("<html>")
    (release / "scope.yaml").write_text("x")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(release / "spektri"))
    assert bundled_program() == release.resolve()
    assert sorted(path for path, _ in find_program(release).paths) == [
        "LICENSE",
        "_internal/base_library.zip",
        "spektri",
    ]


def test_new_client_needs_a_consultant(tmp_path: Path) -> None:
    code, out = cli("new-client", "-y", "--dir", str(tmp_path), "--client", "A",
                    "--target", "10.1.2.3", "--approver", "CISO", "--ticket", "T")  # fmt: skip
    assert code == 2 and "--consultant is required" in out
    assert not (tmp_path / "A").exists()


def test_scope_sign_hash_and_show(tmp_path: Path) -> None:
    path = write_scope(tmp_path / "scope.yaml", ["www.example.com:443"])
    code, out = cli("scope", "show", "--scope", str(path))
    assert code == 0 and "signature none" in out
    code, out = cli("scope", "sign", "--scope", str(path))
    assert code == 0, out
    signer, _ = scope_signer(load_scope(path))
    assert f"signed {path} with {signer}" in out
    assert f'_spektri-scope.www.example.com. IN TXT "spektri-key={signer}"' in out
    code, out = cli("scope", "show", "--scope", str(path))
    assert code == 0 and f"signed by {signer}" in out
    code, out = cli("scope", "hash", "--scope", str(path))
    digest = load_scope(path).sha256()
    assert code == 0 and f"spektri-key={signer}" in out and f"spektri-scope={digest}" in out

    # Editing a signed file by hand voids the key record, and the commands say so.
    path.write_text(path.read_text().replace("name: ", "name: edited-"))
    code, out = cli("scope", "show", "--scope", str(path))
    assert code == 0 and "changed after it was signed" in out
    code, out = cli("scope", "hash", "--scope", str(path))
    assert "re-sign it with: spektri scope sign" in out and "spektri-key=" not in out


def test_pack_refuses_an_expired_scope_and_unsafe_program_zips(tmp_path: Path) -> None:
    write_scope(tmp_path / "scope.yaml", ["127.0.0.2:443"], valid_from=dt.date(2020, 1, 1))
    code, out = cli("pack", "--dir", str(tmp_path), "--client", "A", "--consultant", "B")
    assert code == 2 and "expired" in out

    write_scope(tmp_path / "scope.yaml", ["127.0.0.2:443"])
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("spektri", b"x")
        zf.writestr("../../outside.txt", b"x")
    code, out = cli(
        "pack", "--dir", str(tmp_path), "--client", "A", "--consultant", "B", "--program", str(evil)
    )
    assert code == 2 and "unsafe file name" in out
    code, out = cli(
        "pack", "--dir", str(tmp_path), "--client", "A", "--consultant", "B",
        "-o", str(tmp_path / "p.zip"),
    )  # fmt: skip
    assert code == 0 and "includes no program" in out


def test_no_arguments_in_a_window_starts_guided_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(common.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(guided, "is_interactive", lambda: True)
    monkeypatch.setattr(sys, "argv", ["spektri"])
    monkeypatch.setattr(sys, "stdin", io.StringIO("3\n"))
    with pytest.raises(SystemExit) as exit_info:
        app_module.main()
    assert exit_info.value.code == 0
    assert "There is no scope file" in capsys.readouterr().out


def test_no_arguments_without_a_terminal_prints_help(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(common.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(guided, "is_interactive", lambda: False)
    monkeypatch.setattr(sys, "argv", ["spektri"])
    with pytest.raises(SystemExit) as exit_info:
        app_module.main()
    assert exit_info.value.code == 2
    captured = capsys.readouterr()
    assert "Usage" in captured.out + captured.err


@pytest.mark.parametrize(
    ("value", "expected"), [("1", True), ("yes", True), ("0", False), ("off", False)]
)
def test_pause_setting(monkeypatch: pytest.MonkeyPatch, value: str, expected: bool) -> None:
    monkeypatch.setenv(guided.PAUSE_ENV, value)
    assert guided.should_pause() is expected


def test_no_pause_in_a_terminal_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(guided.PAUSE_ENV)
    monkeypatch.setattr(guided, "WINDOWS", False)
    assert guided.should_pause() is False


def test_never_opens_a_text_browser_without_a_desktop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(guided.NO_BROWSER_ENV)
    monkeypatch.setattr(guided, "WINDOWS", False)
    monkeypatch.setattr(guided.sys, "platform", "linux")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)

    def fail(*_args: object, **_kwargs: object) -> bool:
        raise AssertionError("webbrowser must not run without a desktop")

    monkeypatch.setattr(guided.webbrowser, "open", fail)
    assert guided.open_in_browser(tmp_path / "r.html") is False
