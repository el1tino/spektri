"""The command line: exit codes 0/1/2/3, root refusal, init, scan, report, accept, audit."""

from __future__ import annotations

import datetime as dt
import json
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
