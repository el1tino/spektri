"""Reports: self-contained HTML with a strict CSP, escaping, share-mode redaction."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from conftest import AS_OF
from spektri.core.models import (
    Asset,
    CoverageRecord,
    Criticality,
    Exposure,
    Observation,
    RiskAcceptance,
    Role,
    ScanRun,
    Upgradability,
)
from spektri.core.redact import RedactionMode, Redactor
from spektri.policy.effective import EffectivePolicy
from spektri.policy.loader import LoadedPolicy
from spektri.report.context import REPORT_SCHEMA, ReportInputs, build_context
from spektri.report.render import render_html, render_json, style_hash, write_report
from spektri.risk.engine import RiskEngine

HOSTILE = '<script>alert("x")</script>'


@pytest.fixture
def inputs(effective: EffectivePolicy) -> ReportInputs:
    run = ScanRun(
        tool_version="0.1.0",
        policy_version="2026.12.1",
        policy_sha256="p" * 64,
        scope_sha256="s" * 64,
        profiles=["eu-baseline"],
        operator="alice",
        collectors=["tls"],
        as_of=AS_OF,
    )
    asset = Asset(
        id="a1",
        name="Payments API",
        owner="Maria Virtanen",
        criticality=Criticality.CRITICAL,
        exposure=Exposure.INTERNET,
        upgradability=Upgradability.PACKAGE,
        data_shelf_life_years=10,
        dora_cif=True,
    )
    common = {
        "run_id": run.id,
        "collector": "tls",
        "location": "pay.bank.example:443",
        "host": "pay.bank.example",
        "port": 443,
        "protocol": "tls",
        "asset_id": "a1",
    }
    observations = [
        Observation(
            role=Role.KEY_EXCHANGE,
            raw_name="x25519",
            evidence=f"server picked x25519 {HOSTILE}",
            params={"negotiated": True, "primary": True, "hybrid_supported": False},
            **common,
        ),
        Observation(
            role=Role.CERTIFICATE,
            raw_name="secp256r1",
            evidence="CA certificate",
            params={
                "curve": "secp256r1",
                "is_ca": True,
                "position": 1,
                "primary": True,
                "subject": "CN=Bank CA, O=Bank",
                "issuer": "CN=Root, O=Bank",
                "not_after": "2030-01-01T00:00:00+00:00",
                "fingerprint_sha256": "ef" * 32,
            },
            **common,
        ),
    ]
    for obs in observations:
        alg = effective.normalise(obs.raw_name, obs.params)
        obs.algorithm_id = alg.id if alg else None
    result = RiskEngine(effective, AS_OF).run(observations, {"a1": asset})
    run.finished_at = run.started_at
    return ReportInputs(
        run=run,
        findings=result.findings,
        assets={"a1": asset},
        observations=observations,
        summary={
            "readiness": {
                "percent": 0.0,
                "usages": 2,
                "ready_usages": 0,
                "unclassified": 0,
                "by_role": {},
            },
            "asset_scores": result.asset_scores,
            "connections": 4,
            "refused": 0,
        },
        scope={
            "name": "bank",
            "approver": "Jane CISO",
            "ticket": "CHG-9",
            "valid_from": "2026-12-01",
            "valid_until": "2026-12-31",
        },
        coverage=[
            CoverageRecord(
                collector="tls", location="pay.bank.example:443", status="ok"
            ).model_dump(),
            CoverageRecord(
                collector="tls", location="10.1.2.3:443", status="timeout", detail="no answer"
            ).model_dump(),
        ],
    )


def html_for(
    inputs: ReportInputs,
    loaded: LoadedPolicy,
    effective: EffectivePolicy,
    mode: RedactionMode = RedactionMode.STANDARD,
    audience: str = "tech",
) -> str:
    return render_html(
        build_context(inputs, loaded, effective, Redactor(mode, b"k" * 32), audience)
    )


def test_html_is_self_contained_with_a_hashed_csp(
    inputs: ReportInputs, loaded_policy: LoadedPolicy, effective: EffectivePolicy
) -> None:
    html = html_for(inputs, loaded_policy, effective)
    assert "<script" not in html.lower()
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html)
    css = re.search(r"<style>(.*?)</style>", html, re.S)
    assert css is not None
    assert style_hash(css.group(1)) in html
    assert "default-src &#39;none&#39;" in html
    assert 'style="' not in html  # inline style attributes would be blocked by the CSP


def test_untrusted_text_is_escaped(
    inputs: ReportInputs, loaded_policy: LoadedPolicy, effective: EffectivePolicy
) -> None:
    html = html_for(inputs, loaded_policy, effective)
    assert HOSTILE not in html
    assert "&lt;script&gt;" in html


def test_report_shows_findings_register_and_coverage(
    inputs: ReportInputs, loaded_policy: LoadedPolicy, effective: EffectivePolicy
) -> None:
    html = html_for(inputs, loaded_policy, effective)
    for text in (
        "What changed in December 2026",
        "Next 90 days",
        "Certificate register",
        "SPK-TLS-KEX-001",
        "SPK-PKI-001",
        "Payments API",
        "10.1.2.3:443",
        "timeout",
    ):
        assert text in html, text
    assert "precautionary planning assumption" not in html
    precautionary = EffectivePolicy(loaded_policy.bundle, ["precautionary-2026-12"])
    assert "precautionary planning assumption" in html_for(inputs, loaded_policy, precautionary)
    exec_html = html_for(inputs, loaded_policy, effective, audience="exec")
    assert "Certificate register" not in exec_html and "Next 90 days" in exec_html


def test_share_mode_pseudonymises_hosts_and_people(
    inputs: ReportInputs, loaded_policy: LoadedPolicy, effective: EffectivePolicy
) -> None:
    html = html_for(inputs, loaded_policy, effective, RedactionMode.SHARE)
    data = render_json(
        build_context(inputs, loaded_policy, effective, Redactor(RedactionMode.SHARE, b"k" * 32))
    )
    for secret in ("pay.bank.example", "10.1.2.3", "Maria Virtanen", "Jane CISO", "alice"):
        assert secret not in html, secret
        assert secret not in data, secret
    assert "host-" in html and ":443" in html


def test_json_report_schema_and_findings(
    inputs: ReportInputs, loaded_policy: LoadedPolicy, effective: EffectivePolicy
) -> None:
    data = json.loads(render_json(build_context(inputs, loaded_policy, effective, Redactor())))
    assert data["schema"] == REPORT_SCHEMA
    kex = next(f for f in data["findings"] if f["rule_id"] == "SPK-TLS-KEX-001")
    assert (kex["score"], kex["priority"]) == (62, "P2")
    assert kex["remediation"]["verify"].endswith("pay.bank.example:443")
    assert data["summary"]["counts"]["P1"] == 1
    assert data["certificates"][0]["fingerprint_sha256"] == "ef" * 32


def test_reports_are_written_owner_only(tmp_path: Path) -> None:
    path = tmp_path / "out" / "r.html"
    write_report("x", path)
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_share_mode_hides_certificate_names_and_acceptance_reasons(
    inputs: ReportInputs, loaded_policy: LoadedPolicy, effective: EffectivePolicy
) -> None:
    """Leaf CNs name internal services, and free text can name anyone: both leaked."""
    cert = inputs.observations[1]
    cert.params["subject"] = "CN=secret-host.corp.example, O=Bank"
    cert.evidence = "leaf certificate #0 CN=secret-host.corp.example: secp256r1 key"
    finding = inputs.findings[0]
    finding.evidence = cert.evidence
    finding.risk_acceptance = RiskAcceptance(
        owner="Mari Metsä", reason="Mari Metsä approved, see secret-host", until=AS_OF
    )
    for out in (
        html_for(inputs, loaded_policy, effective, RedactionMode.SHARE),
        render_json(
            build_context(
                inputs, loaded_policy, effective, Redactor(RedactionMode.SHARE, b"k" * 32)
            )
        ),
    ):
        for secret in ("secret-host", "corp.example", "Mari", "Metsä"):
            assert secret not in out, secret
        assert "withheld in share mode" in out
    standard = html_for(inputs, loaded_policy, effective)
    assert "secret-host.corp.example" in standard and "Mari Metsä approved" in standard


def test_rewriting_a_report_tightens_its_permissions(tmp_path: Path) -> None:
    path = tmp_path / "r.html"
    path.write_text("old")
    path.chmod(0o644)
    write_report("new", path)
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_finding_and_run_lookups_need_a_unique_literal_prefix(
    inputs: ReportInputs, tmp_path: Path
) -> None:
    """`spektri accept ""` used to accept an arbitrary finding; '%' and '_' were SQL
    wildcards; an ambiguous prefix silently picked one finding."""
    from spektri.core.errors import SpektriError
    from spektri.core.store import Store

    first, second = inputs.findings[0], inputs.findings[1]
    second.key = first.key[:8] + "z" * (len(first.key) - 8)  # shares an 8-char prefix
    with Store(tmp_path / "db.sqlite") as store:
        store.create_run(inputs.run, "{}")
        store.save_findings(inputs.findings)
        found = store.find_finding(first.key)
        assert found is not None and found.key == first.key
        found = store.find_finding(first.key[:10])
        assert found is not None and found.key == first.key
        for bad in ("", "   ", "%", first.key[:3]):
            with pytest.raises(SpektriError):
                store.find_finding(bad)
        with pytest.raises(SpektriError, match="matches 2 findings"):
            store.find_finding(first.key[:8])
        assert store.find_finding("%" * 8) is None
        assert store.find_finding("_" * 8) is None
        with pytest.raises(SpektriError):
            store.get_run("")
        assert store.get_run("%") is None
        run = store.get_run(inputs.run.id[:8])
        assert run is not None and run.id == inputs.run.id
