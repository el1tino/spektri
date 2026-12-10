"""Scope Guard: every target must be approved before any byte is sent (spec 7)."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from conftest import AS_OF
from spektri.core.errors import ScopeFileError, ScopeViolation, TargetError
from spektri.core.scope import (
    Exclusions,
    ScopeFile,
    ScopeGuard,
    Targets,
    default_scope,
    dump_scope,
    load_scope,
    parse_endpoint,
)

RESOLVE = {
    "intranet.lab": ["10.0.0.5"],
    "www.example.eu": ["93.184.216.34"],
    "mixed.lab": ["10.0.0.9", "10.9.9.9"],
}


def resolver(host: str) -> list[str]:
    if host not in RESOLVE:
        raise OSError("NXDOMAIN")
    return RESOLVE[host]


def guard(
    *, txt: dict[str, list[str]] | None = None, today: dt.date = AS_OF, **targets: object
) -> ScopeGuard:
    scope = ScopeFile(
        name="t",
        approver="CISO",
        ticket="CHG-1",
        valid_from=AS_OF,
        valid_until=AS_OF + dt.timedelta(days=30),
        targets=Targets.model_validate({"ports": [443, 22], **targets}),
        exclude=Exclusions(hosts=["printer.lab"], cidrs=["10.0.0.128/25"]),
    )
    records = txt or {}
    return ScopeGuard(
        scope, resolver=resolver, txt_resolver=lambda name: records.get(name, []), today=today
    )


def test_listed_internal_host_is_authorized() -> None:
    ep = guard(hosts=["intranet.lab"]).authorize("intranet.lab", 443)
    assert (ep.ip, ep.port, ep.protocol, ep.exposure_hint) == ("10.0.0.5", 443, "tls", "internal")
    assert ep.sni == "intranet.lab"


def test_port_outside_scope_is_refused() -> None:
    g = guard(hosts=["intranet.lab"])
    with pytest.raises(ScopeViolation, match="port 8443"):
        g.authorize("intranet.lab", 8443)
    assert g.refused and g.refused[0][0] == "intranet.lab:8443"


def test_unlisted_host_and_address_are_refused() -> None:
    g = guard(cidrs=["10.0.0.0/24"])
    with pytest.raises(ScopeViolation):
        g.authorize("192.168.1.1", 443)
    with pytest.raises(ScopeViolation):
        g.authorize("unknown.lab", 443)
    assert g.authorize("10.0.0.7", 22).protocol == "ssh"


def test_exclusions_win_over_inclusion() -> None:
    g = guard(cidrs=["10.0.0.0/24"], hosts=["printer.lab"])
    with pytest.raises(ScopeViolation, match="excluded"):
        g.authorize("10.0.0.200", 443)
    with pytest.raises(ScopeViolation, match="excluded"):
        g.authorize("printer.lab", 443)


def test_public_ip_literal_is_refused_even_inside_a_cidr() -> None:
    with pytest.raises(ScopeViolation, match="public IP literals"):
        guard(cidrs=["93.184.216.0/24"]).authorize("93.184.216.34", 443)


def test_internet_host_needs_dns_proof() -> None:
    g = guard(hosts=["www.example.eu"])
    with pytest.raises(ScopeViolation, match="DNS proof") as refused:
        g.authorize("www.example.eu", 443)
    digest = g.scope_sha256
    # The refusal names the actual records to publish, not a "<domain>" placeholder.
    message = str(refused.value)
    assert "<domain>" not in message
    assert "_spektri-scope.www.example.eu" in message
    assert "_spektri-scope.example.eu" in message
    assert f'"spektri-scope={digest}"' in message
    proved = guard(
        hosts=["www.example.eu"], txt={"_spektri-scope.example.eu": [f"spektri-scope={digest}"]}
    )
    assert proved.authorize("www.example.eu", 443).exposure_hint == "internet"


def test_wildcard_hosts_match_subdomains_only() -> None:
    g = guard(hosts=["*.lab"])
    assert g.authorize("intranet.lab", 443).ip == "10.0.0.5"
    with pytest.raises(ScopeViolation):
        g.authorize("lab", 443)


def test_explicit_endpoint_authorizes_its_port_and_protocol() -> None:
    g = guard(endpoints=["smtp://intranet.lab:2525"])
    assert g.authorize("intranet.lab", 2525).protocol == "smtp"
    with pytest.raises(ScopeViolation, match="only as smtp"):
        g.authorize("intranet.lab", 2525, "tls")


def test_egress_guard_blocks_unapproved_addresses() -> None:
    g = guard(hosts=["intranet.lab"])
    with pytest.raises(ScopeViolation):
        g.assert_connect_allowed("10.0.0.5", 443)  # not authorized yet
    g.authorize("intranet.lab", 443)
    g.assert_connect_allowed("10.0.0.5", 443)
    with pytest.raises(ScopeViolation):
        g.assert_connect_allowed("10.0.0.5", 22)


def test_expired_and_future_scopes_are_rejected() -> None:
    with pytest.raises(ScopeFileError, match="expired"):
        guard(hosts=["intranet.lab"], today=AS_OF + dt.timedelta(days=31))
    with pytest.raises(ScopeFileError, match="not valid until"):
        guard(hosts=["intranet.lab"], today=AS_OF - dt.timedelta(days=1))


def test_large_scope_needs_confirmation() -> None:
    scope = default_scope("big", "CISO", "CHG-2", cidrs=["10.0.0.0/8"], today=AS_OF)
    with pytest.raises(ScopeFileError, match="/16"):
        ScopeGuard(scope, today=AS_OF)
    assert ScopeGuard(scope, today=AS_OF, confirm_large_scope=True).scope_sha256 == scope.sha256()


def test_scope_hash_is_stable_across_dump_and_load(tmp_path: Path) -> None:
    scope = default_scope(
        "s", "CISO", "CHG-3", hosts=["intranet.lab"], cidrs=["10.0.0.0/30"], today=AS_OF
    )
    path = tmp_path / "scope.yaml"
    path.write_text(dump_scope(scope))
    assert load_scope(path).sha256() == scope.sha256()
    planned = ScopeGuard(load_scope(path), resolver=resolver, today=AS_OF).planned_targets()
    assert {(s.host, s.port) for s in planned} == {
        ("intranet.lab", 443),
        ("10.0.0.1", 443),
        ("10.0.0.2", 443),
    }


def test_scope_file_requires_approver_and_ticket(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    path.write_text(
        "name: x\napprover: ''\nticket: T\nvalid_from: 2026-12-01\nvalid_until: 2026-12-31\ntargets: {}\n"
    )
    with pytest.raises(ScopeFileError):
        load_scope(path)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("lab.example", ("lab.example", 443, None)),
        ("lab.example:8443", ("lab.example", 8443, None)),
        ("ssh://10.0.0.1", ("10.0.0.1", 22, "ssh")),
        ("smtp://mx.lab:587", ("mx.lab", 587, "smtp")),
        ("[2001:db8::1]:993", ("2001:db8::1", 993, None)),
    ],
)
def test_parse_endpoint(text: str, expected: tuple[str, int, str | None]) -> None:
    spec = parse_endpoint(text)
    assert (spec.host, spec.port, spec.protocol) == expected


@pytest.mark.parametrize("text", ["ftp://x:21", "host:notaport", ":443", "host:70000"])
def test_parse_endpoint_rejects_garbage(text: str) -> None:
    with pytest.raises(TargetError):
        parse_endpoint(text)


# --- regressions -------------------------------------------------------------------------
def test_ip_under_exclude_hosts_is_excluded_like_a_cidr() -> None:
    """An OT device's address written under exclude.hosts must never be probed."""
    scope = ScopeFile(
        name="t",
        approver="CISO",
        ticket="CHG-1",
        valid_from=AS_OF,
        valid_until=AS_OF,
        targets=Targets(cidrs=["10.20.0.0/29"], ports=[443]),
        exclude=Exclusions(hosts=["10.20.0.5", "fd00:0::5"]),
    )
    g = ScopeGuard(scope, resolver=lambda _h: ["10.20.0.5"], today=AS_OF)
    assert "10.20.0.5" not in [s.host for s in g.planned_targets()]
    with pytest.raises(ScopeViolation, match="excluded"):
        g.authorize("10.20.0.5", 443)
    with pytest.raises(ScopeViolation, match="excluded"):
        g.authorize("fd00::5", 443)


def test_ip_under_hosts_is_approved_like_a_32() -> None:
    """`spektri init -t 10.0.0.1` writes the address under hosts; it must be scannable."""
    g = guard(hosts=["10.0.0.1", "intranet.lab"])
    assert g.authorize("10.0.0.1", 443).ip == "10.0.0.1"
    with pytest.raises(ScopeViolation):
        g.authorize("10.0.0.2", 443)


def test_ip_spellings_match_and_ipv6_is_bracketed() -> None:
    g = guard(endpoints=["tls://[0:0::1]:8443", "tls://[FD00::1]:8443"])
    assert g.authorize("::1", 8443).location == "[::1]:8443"
    assert g.authorize("fd00:0::1", 8443).location == "[fd00::1]:8443"
    with pytest.raises(ScopeViolation) as exc:
        g.authorize("fd00::2", 8443)
    assert str(exc.value).startswith("[fd00::2]:8443")


@pytest.mark.parametrize("bad", ["a" * 64 + ".example.com", "a..b", "local host", "-x.lab", "[/x]"])
def test_invalid_host_names_are_refused_not_crashed(bad: str) -> None:
    with pytest.raises(TargetError):
        parse_endpoint(bad)
    g = guard(hosts=["intranet.lab"])
    with pytest.raises(ScopeViolation, match="invalid host name"):
        g.authorize(bad, 443)


def test_unicode_host_names_become_idna() -> None:
    assert parse_endpoint("Bücher.Example").host == "xn--bcher-kva.example"


def test_invalid_host_in_scope_file_is_a_scope_error(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    text = dump_scope(default_scope("t", "A", "T", hosts=["ok.lab"], today=AS_OF))
    path.write_text(text.replace("ok.lab", "bad..lab"), encoding="utf-8")
    with pytest.raises(ScopeFileError, match="invalid host name"):
        load_scope(path)


def test_huge_cidrs_are_not_expanded_even_when_confirmed() -> None:
    """An IPv6 /64 with --confirm-large-scope used to build a 2**64-element list."""
    scope = default_scope("t", "A", "T", cidrs=["fd00::/64"], today=AS_OF)
    g = ScopeGuard(scope, today=AS_OF, confirm_large_scope=True)
    with pytest.raises(ScopeFileError, match="expands at most"):
        g.planned_targets()
    # The CIDR still authorizes a named target inside it.
    assert g.authorize("fd00::7", 443).ip == "fd00::7"


def test_scope_file_in_windows_encoding_loads(tmp_path: Path) -> None:
    text = dump_scope(default_scope("t", "Järvinen", "T", hosts=["ok.lab"], today=AS_OF))
    path = tmp_path / "scope.yaml"
    path.write_bytes(text.encode("cp1252"))
    assert load_scope(path).approver == "Järvinen"
    path.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))  # UTF-8 with a BOM
    assert load_scope(path).approver == "Järvinen"


def test_proof_names_skip_ip_literals_and_include_endpoints() -> None:
    from spektri.core.scope import ScopeFile, Targets, proof_names, proof_record

    scope = ScopeFile(
        name="n",
        approver="a",
        ticket="t",
        valid_from=AS_OF,
        valid_until=AS_OF,
        targets=Targets(
            hosts=["10.0.0.5", "*.example.com", "www.example.org", "intranet"],
            endpoints=["smtp://mail.example.net:25", "[2001:db8::1]:443"],
        ),
    )
    assert proof_names(scope) == ["example.com", "mail.example.net", "www.example.org"]
    assert (
        proof_record("example.com", "ab") == '_spektri-scope.example.com. IN TXT "spektri-scope=ab"'
    )
