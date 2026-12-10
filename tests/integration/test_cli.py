"""The command line: exit codes 0/1/2/3, root refusal, init, scan, report, accept, audit."""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from spektri.cli import common
from spektri.cli.app import app
from support import PKI, SSHServer, TLSServer, running, tls_context

runner = CliRunner()


def cli(*args: str) -> tuple[int, str]:
    # Tests may run as root in containers; the root refusal has its own test.
    result = runner.invoke(app, ["--allow-root", *args], catch_exceptions=False)
    return result.exit_code, result.output


def test_root_is_refused_without_allow_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(common.os, "geteuid", lambda: 0)
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 2
    assert "refuses to run as root" in result.output
    assert runner.invoke(app, ["--allow-root", "version"]).exit_code == 0


def test_version_and_policy_commands() -> None:
    code, out = cli("version")
    assert code == 0 and "policy 2026.12.1" in out
    code, out = cli("policy", "verify")
    assert code == 0 and "ml-dsa-65:" in out
    code, out = cli("policy", "explain", "SPK-PKI-001")
    assert code == 0 and "2027-03-15" in out
    assert cli("policy", "explain", "SPK-NOPE")[0] == 2
    code, out = cli("policy", "show", "--profile", "dora")
    assert code == 0 and "* dora" in out


def test_init_writes_scope_and_refuses_to_overwrite(tmp_path: Path) -> None:
    args = [
        "init",
        "--dir",
        str(tmp_path),
        "-y",
        "--no-scan",
        "--target",
        "10.0.0.0/30,intranet.lab",
        "--approver",
        "CISO",
        "--ticket",
        "CHG-1",
        "--shelf-life",
        "10",
        "--ot-exclude",
        "10.0.0.2",
    ]
    code, out = cli(*args)
    assert code == 0, out
    scope = (tmp_path / "scope.yaml").read_text()
    assert "10.0.0.0/30" in scope and "intranet.lab" in scope and "10.0.0.2/32" in scope
    assert "data_shelf_life_years: 10.0" in (tmp_path / "assets.yaml").read_text()
    code, out = cli("scope", "hash", "--scope", str(tmp_path / "scope.yaml"))
    assert code == 0 and len(out.split()[0]) == 64
    assert cli(*args)[0] == 2  # already exists
    assert (
        cli("init", "--dir", str(tmp_path / "x"), "-y", "--target", "10.0.0.1")[0] == 2
    )  # no approver


def test_check_outside_scope_exits_3(tmp_path: Path) -> None:
    cli(
        "init",
        "--dir",
        str(tmp_path),
        "-y",
        "--no-scan",
        "--target",
        "10.0.0.1",
        "--approver",
        "CISO",
        "--ticket",
        "CHG-1",
    )
    code, out = cli("check", "10.9.9.9:443", "--scope", str(tmp_path / "scope.yaml"))
    assert code == 3
    assert "refused" in out
    code, _ = cli("check", "10.0.0.1:443", "--scope", str(tmp_path / "missing.yaml"))
    assert code == 3


@pytest.mark.network
def test_scan_report_accept_audit_round_trip(tmp_path: Path, pki_p256: PKI) -> None:
    tls = TLSServer(host="127.0.0.2", context=tls_context(pki_p256, curve="X25519"))
    ssh = SSHServer(host="127.0.0.3")
    with running(tls, ssh):
        code, out = cli(
            "init",
            "--dir",
            str(tmp_path),
            "-y",
            "--no-scan",
            "--target",
            f"tls://{tls.endpoint},ssh://{ssh.endpoint}",
            "--approver",
            "Lab Owner",
            "--ticket",
            "LAB-7",
        )
        assert code == 0, out
        scope = str(tmp_path / "scope.yaml")
        report = tmp_path / "r.html"
        data = tmp_path / "r.json"
        code, out = cli(
            "scan", "network", "--scope", scope, "--report", str(report), "--json", str(data)
        )
        assert code == 0, out
        assert cli("scan", "network", "--scope", scope, "--fail-on", "P4")[0] == 1
    assert report.read_text().startswith("<!DOCTYPE html>")
    findings = json.loads(data.read_text())["findings"]
    assert any(f["rule_id"] == "SPK-TLS-KEX-001" for f in findings)

    key = next(f["key"] for f in findings if f["rule_id"] == "SPK-TLS-KEX-001")
    past = (dt.date.today() - dt.timedelta(days=1)).isoformat()
    far = (dt.date.today() + dt.timedelta(days=500)).isoformat()
    soon = (dt.date.today() + dt.timedelta(days=90)).isoformat()
    assert cli("accept", key, "--reason", "r", "--owner", "o", "--until", past)[0] == 2
    assert cli("accept", key, "--reason", "r", "--owner", "o", "--until", far)[0] == 2
    assert cli("accept", "nope", "--reason", "r", "--owner", "o", "--until", soon)[0] == 2
    code, out = cli(
        "accept", key[:8], "--reason", "migrating in Q1", "--owner", "CISO", "--until", soon
    )
    assert code == 0, out

    code, out = cli("report", "-f", "json", "--redact", "share")
    assert code == 0
    shared = json.loads(out)
    assert "127.0.0.2" not in out
    accepted = [f for f in shared["findings"] if f["status"] == "accepted"]
    assert accepted and accepted[0]["risk_acceptance"]["owner"] != "CISO"  # pseudonymised
    code, out = cli("plan")
    assert code == 0 and "Wave 0" in out
    code, out = cli("audit", "verify")
    assert code == 0 and "intact" in out
    code, out = cli("audit", "show")
    assert "risk.accept" in out and "report.export" in out
    assert cli("purge", "--keep", "1")[0] == 0
    assert cli("purge")[0] == 2


# --- regressions -------------------------------------------------------------------------
def _init(tmp_path: Path, *extra: str) -> Path:
    code, out = cli(
        "init", "--dir", str(tmp_path), "-y", "--no-scan", "--approver", "A", "--ticket", "T",
        *extra,
    )  # fmt: skip
    assert code == 0, out
    return tmp_path / "scope.yaml"


@pytest.mark.network
def test_ip_targets_from_init_are_scanned_not_refused(tmp_path: Path, pki_p256: PKI) -> None:
    tls = TLSServer(host="127.0.0.2", context=tls_context(pki_p256))
    with running(tls):
        scope = _init(tmp_path, "--target", "127.0.0.2", "--port", str(tls.port))
        data = tmp_path / "r.json"
        code, out = cli("scan", "network", "--scope", str(scope), "--json", str(data))
    assert code == 0, out
    coverage = json.loads(data.read_text())["coverage"]
    assert [c["status"] for c in coverage] == ["ok"]
    assert tls.connections > 0


def test_ot_exclusion_with_a_port_is_kept(tmp_path: Path) -> None:
    scope = _init(
        tmp_path, "--target", "10.20.0.0/29", "--ot-exclude", "10.20.0.5:502",
        "--ot-exclude", "plc.lab:102",
    )  # fmt: skip
    text = scope.read_text()
    assert "10.20.0.5/32" in text and "plc.lab" in text
    code, out = cli("scope", "show", "--scope", str(scope))
    assert code == 0 and "10.20.0.5:" not in out


class _MarkupSMTP:
    """An SMTP server whose greeting is Rich markup."""

    def __init__(self) -> None:
        import socket
        import threading

        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]

        def serve() -> None:
            while True:
                try:
                    conn, _ = self.sock.accept()
                except OSError:
                    return
                with conn:
                    conn.sendall(b"[/bold] [link=http://x]hi\r\n")

        threading.Thread(target=serve, daemon=True).start()


@pytest.mark.network
def test_server_text_that_looks_like_markup_cannot_crash_the_output(tmp_path: Path) -> None:
    server = _MarkupSMTP()
    try:
        scope = _init(tmp_path, "--target", f"smtp://127.0.0.1:{server.port}")
        report = tmp_path / "r.html"
        code, out = cli("scan", "network", "--scope", str(scope), "-o", str(report))
    finally:
        server.sock.close()
    assert code == 2, out  # nothing could be scanned; not a crash (exit 1)
    assert "[/bold]" in out and report.exists()


def test_error_text_with_markup_is_printed_literally() -> None:
    code, out = cli("scope", "show", "--scope", "[/x].yaml")
    assert code == 3 and "[/x].yaml" in out


def test_unexpected_errors_exit_2_not_1(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exit 1 means 'findings at or above --fail-on'; a crash must not look like that."""
    from spektri.cli import app as app_module

    def boom() -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(app_module, "data_dir", boom)
    result = runner.invoke(app, ["--allow-root", "where"])
    assert result.exit_code == 2
    assert "internal error" in result.output and "boom" in result.output


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("excel-utf8.csv", "﻿name,match,owner,criticality\r\nWeb,www.lab,Mari Metsä,high\r\n"),
        ("excel-fi.csv", "﻿name;match;owner;criticality\r\nWeb;www.lab;Mari Metsä;High\r\n"),
        ("excel-ansi.csv", b"name;match;owner\r\nWeb;www.lab;Mari Mets\xe4\r\n"),
        ("unicode.txt", "name\tmatch\towner\r\nWeb\twww.lab\tMari Metsä\r\n".encode("utf-16")),
    ],
)
def test_assets_import_reads_spreadsheet_csv(tmp_path: Path, name: str, data: str | bytes) -> None:
    src = tmp_path / name
    if isinstance(data, str):
        src.write_text(data, encoding="utf-8")
    else:
        src.write_bytes(data)
    out = tmp_path / "assets.yaml"
    code, text = cli("assets", "import", str(src), "-o", str(out))
    assert code == 0, text
    written = out.read_text(encoding="utf-8")
    assert "name: Web" in written and "Mari Metsä" in written and "www.lab" in written


def test_init_reads_semicolon_csv_with_bom(tmp_path: Path) -> None:
    src = tmp_path / "targets.csv"
    src.write_text("﻿target;owner\r\n10.0.0.1;Mari\r\n", encoding="utf-8")
    scope = _init(tmp_path / "out", "--targets-csv", str(src))
    assert "10.0.0.1" in scope.read_text()


def test_mistyped_assets_or_local_policy_path_is_an_error(tmp_path: Path) -> None:
    scope = str(_init(tmp_path, "--target", "127.0.0.2", "--port", "9"))
    for option in ("--assets", "--policy-local"):
        code, out = cli("scan", "network", "--scope", scope, option, str(tmp_path / "typo.yaml"))
        assert code == 2, out
        assert "typo.yaml" in out and "internal error" not in out


def test_unreadable_working_directory_is_a_clear_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = str(_init(tmp_path, "--target", "127.0.0.2", "--port", "9"))
    real_stat = Path.stat

    def stat(self: Path, **kwargs: bool) -> os.stat_result:
        if str(self) == "policy.local.yaml":
            raise PermissionError(13, "Permission denied", str(self))
        return real_stat(self, **kwargs)

    monkeypatch.setattr(Path, "stat", stat)
    code, out = cli("scan", "network", "--scope", scope)
    assert code == 2, out
    assert "cannot check for policy.local.yaml: Permission denied" in out


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="root ignores directory permissions"
)
def test_scan_from_a_directory_the_user_cannot_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Docker lab runs the scanner as another user in a home it cannot read."""
    scope = str(_init(tmp_path, "--target", "127.0.0.2", "--port", "9"))
    locked = tmp_path / "locked"
    locked.mkdir()
    monkeypatch.chdir(locked)
    locked.chmod(0)
    try:
        code, out = cli("scan", "network", "--scope", scope)
    finally:
        locked.chmod(0o700)
    assert code == 2, out
    assert "cannot check for" in out and "internal error" not in out


def test_unwritable_report_path_is_a_clear_error(tmp_path: Path) -> None:
    """Found by the Docker lab: the report directory belonged to another user."""
    scope = str(_init(tmp_path, "--target", "127.0.0.2", "--port", "9"))
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("")
    code, out = cli("scan", "network", "--scope", scope, "--json", str(blocker / "r.json"))
    assert code == 2, out
    assert "cannot write the report to" in out and "internal error" not in out
    assert "spektri report --run" in out


@pytest.mark.network
def test_unreadable_trust_store_does_not_fail_the_scan(
    tmp_path: Path, pki_p256: PKI, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Found in a usability walkthrough: SSL_CERT_FILE named a file the user could not
    read, Path.is_file() raised PermissionError, and every TLS endpoint was lost as an
    internal error. The trust store only adds an unsent root; it is optional."""
    import ssl

    from spektri.collectors.network import x509info

    locked = "/locked/ca-bundle.crt"
    real_is_file = Path.is_file

    def is_file(self: Path, **kwargs: bool) -> bool:
        if str(self) == locked:
            raise PermissionError(13, "Permission denied", locked)
        return real_is_file(self, **kwargs)

    monkeypatch.setenv("SSL_CERT_FILE", locked)
    monkeypatch.setattr(Path, "is_file", is_file)
    # Serve the leaf alone, so Spektri looks in the trust store for its issuer.
    leaf = tmp_path / "leaf.pem"
    end = "-----END CERTIFICATE-----"
    leaf.write_text(pki_p256.chain_pem.read_text().split(end)[0] + end + "\n")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(leaf, pki_p256.key_pem)
    tls = TLSServer(host="127.0.0.2", context=context)
    x509info.trust_store.cache_clear()
    try:
        with running(tls):
            scope = _init(tmp_path / "scope", "--target", "127.0.0.2", "--port", str(tls.port))
            data = tmp_path / "r.json"
            code, out = cli("scan", "network", "--scope", str(scope), "--json", str(data))
    finally:
        x509info.trust_store.cache_clear()
    assert code == 0, out
    report = json.loads(data.read_text())
    assert [c["status"] for c in report["coverage"]] == ["ok"]
    assert report["certificates"]


def test_plan_says_1_open_finding_not_findings() -> None:
    from spektri.report.context import plural

    assert plural(1, "open finding") == "1 open finding"
    assert plural(0, "open finding") == "0 open findings"
    assert plural(2, "endpoint") == "2 endpoints"
