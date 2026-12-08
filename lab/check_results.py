"""Check a lab scan report against the expected results in lab/README.md.

    python3 lab/check_results.py lab/out/lab-report.json

Prints one line per lab server and exits 1 if any expectation fails. Standard library
only, so it runs on the host without installing Spektri.
"""

from __future__ import annotations

import json
import os
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Expect:
    note: str
    open: frozenset[str] = frozenset()  # rules that must be open here
    absent: frozenset[str] = frozenset()  # rules that must not be open here
    only: frozenset[str] | None = None  # if set, no other rule may be open here
    negotiated: str | None = None  # TLS group or SSH key exchange chosen for a modern client
    groups_all_pq: bool = False  # every group found is an ML-KEM hybrid
    groups_include: frozenset[str] = frozenset()
    certificates: bool = False  # the chain was read
    software: str | None = None  # the SSH banner's software starts with this
    priority: dict[str, str] = field(default_factory=dict)  # rule -> expected priority


def _rules(*ids: str) -> frozenset[str]:
    return frozenset(ids)


# The table in lab/README.md, as data. Keys are report locations.
EXPECTED: dict[str, Expect] = {
    "172.30.0.10:443": Expect(
        "nginx, OpenSSL 3.5",
        absent=_rules("SPK-TLS-KEX-001"),
        negotiated="X25519MLKEM768",
    ),
    "172.30.0.11:443": Expect(
        "nginx, OpenSSL 3.0",
        open=_rules("SPK-TLS-KEX-001"),
        negotiated="x25519",
    ),
    "172.30.0.12:443": Expect(
        "nginx, hybrid groups only",
        absent=_rules("SPK-TLS-KEX-001"),
        negotiated="X25519MLKEM768",
        groups_all_pq=True,
        groups_include=frozenset({"X25519MLKEM768", "SecP256r1MLKEM768"}),
    ),
    "172.30.0.13:443": Expect(
        "P-256 intermediate CA",
        open=_rules("SPK-PKI-001"),
        priority={"SPK-PKI-001": "P1"},
    ),
    "172.30.0.14:443": Expect("P-384 intermediate CA", absent=_rules("SPK-PKI-001")),
    "172.30.0.15:443": Expect(
        "RSA-1024 leaf, TLS 1.0/1.1", open=_rules("SPK-PKI-004", "SPK-TLS-VER-001")
    ),
    "172.30.0.16:443": Expect("SHA-1 signed leaf", open=_rules("SPK-PKI-003")),
    "172.30.0.20:22": Expect(
        "OpenSSH 9.6",
        open=_rules("SPK-SSH-KEX-002", "SPK-LIB-OPENSSH-001"),
        absent=_rules("SPK-SSH-KEX-001"),
        negotiated="sntrup761x25519-sha512@openssh.com",
        software="OpenSSH_9.6",
    ),
    "172.30.0.21:22": Expect(
        "OpenSSH 10.x",
        only=_rules("SPK-SSH-HOSTKEY-001"),
        negotiated="mlkem768x25519-sha256",
        software="OpenSSH_10.",
    ),
    "172.30.0.22:22": Expect(
        "Dropbear 2020.81", open=_rules("SPK-SSH-KEX-001"), software="dropbear_2020.81"
    ),
    "172.30.0.30:25": Expect("Postfix, STARTTLS", certificates=True),
}


def check(report: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    if report.get("scope", {}).get("refused"):
        problems.append(f"scope guard refused {report['scope']['refused']} target(s)")

    open_rules: dict[str, dict[str, str]] = defaultdict(dict)
    for finding in report.get("findings", []):
        if finding.get("status") == "open":
            open_rules[finding["location"]][finding["rule_id"]] = finding["priority"]
    coverage = {c["location"]: c for c in report.get("coverage", [])}
    inventory = {i["location"]: i for i in report.get("inventory", [])}

    for location, want in EXPECTED.items():
        here: list[str] = []
        cov = coverage.get(location)
        if cov is None:
            here.append("not scanned")
        elif cov.get("status") != "ok":
            here.append(f"coverage {cov.get('status')}: {cov.get('detail')}")
        rules = open_rules.get(location, {})
        here += [f"{r} missing" for r in sorted(want.open - rules.keys())]
        here += [f"{r} reported but not expected" for r in sorted(want.absent & rules.keys())]
        if want.only is not None:
            here += [f"{r} reported but not expected" for r in sorted(rules.keys() - want.only)]
        for rule, priority in want.priority.items():
            if rule in rules and rules[rule] != priority:
                here.append(f"{rule} is {rules[rule]}, expected {priority}")

        inv = inventory.get(location, {})
        if want.negotiated and inv.get("negotiated_group") != want.negotiated:
            here.append(f"negotiated {inv.get('negotiated_group')!r}, expected {want.negotiated!r}")
        groups = {g["name"] for g in inv.get("groups", [])}
        if want.groups_include - groups:
            here.append(f"groups {sorted(groups)} lack {sorted(want.groups_include - groups)}")
        if want.groups_all_pq and any("MLKEM" not in g.upper() for g in groups):
            here.append(f"classical group accepted: {sorted(groups)}")
        if want.certificates and not inv.get("certificates"):
            here.append("no certificate chain read")
        if want.software and not str(inv.get("software") or "").startswith(want.software):
            here.append(f"software {inv.get('software')!r}, expected {want.software}*")

        status = "ok  " if not here else "FAIL"
        found = ", ".join(sorted(rules)) or "no findings"
        print(f"{status} {location:<16} {want.note:<28} {found}")
        problems += [f"{location} ({want.note}): {p}" for p in here]

    unexpected = sorted(set(coverage) - set(EXPECTED))
    problems += [f"{loc}: scanned but not in the expected results" for loc in unexpected]
    return problems


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    report = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    problems = check(report)
    for problem in problems:
        print(f"::error::{problem}" if os.environ.get("GITHUB_ACTIONS") else problem)
    print(f"{len(EXPECTED)} lab servers checked, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
