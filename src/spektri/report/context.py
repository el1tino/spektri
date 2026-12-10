"""Build the report context shared by the JSON and HTML outputs (spec 8.4)."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from spektri import __version__
from spektri.core.models import Asset, Finding, FindingStatus, Observation, Priority, Role, ScanRun
from spektri.core.redact import Redactor, dn_hostnames
from spektri.core.store import Store
from spektri.policy.effective import EffectivePolicy
from spektri.policy.loader import LoadedPolicy

REPORT_SCHEMA = "spektri-report/1"
PRIORITIES = ("P1", "P2", "P3", "P4")


def plural(count: int, noun: str) -> str:
    """``plural(1, "open finding")`` is "1 open finding"; 2 gives "2 open findings"."""
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


@dataclass
class ReportInputs:
    run: ScanRun
    findings: list[Finding]
    assets: dict[str, Asset]
    observations: list[Observation]
    summary: dict[str, Any]
    scope: dict[str, Any]
    coverage: list[dict[str, str]]

    @classmethod
    def from_store(cls, store: Store, run: ScanRun) -> ReportInputs:
        scope_json = store.get_run_scope_json(run.id)
        return cls(
            run=run,
            findings=store.get_findings(run.id),
            assets={a.id: a for a in store.get_assets(run.id)},
            observations=store.get_observations(run.id),
            summary=store.get_run_summary(run.id),
            scope=json.loads(scope_json) if scope_json else {},
            coverage=[c.model_dump() for c in store.get_coverage(run.id)],
        )


def _fill(template: str, location: str, protocol: str) -> str:
    host, _, port = location.rpartition(":")
    return template.format(location=location, host=host, port=port, protocol=protocol)


def build_context(
    inputs: ReportInputs,
    loaded: LoadedPolicy,
    policy: EffectivePolicy,
    redactor: Redactor,
    audience: str = "tech",
) -> dict[str, Any]:
    run = inputs.run
    bundle = policy.bundle
    hosts = sorted({o.host for o in inputs.observations if o.host})
    hosts += [c["location"].rpartition(":")[0] for c in inputs.coverage]
    for cert_obs in inputs.observations:
        if cert_obs.role is Role.CERTIFICATE:
            hosts += dn_hostnames(str(cert_obs.params.get("subject", "")))
            hosts += dn_hostnames(str(cert_obs.params.get("issuer", "")))

    def loc(value: str) -> str:
        return redactor.location(value)

    def text(value: str) -> str:
        return redactor.text(value, hosts)

    remediations = {r.id: r for r in bundle.remediations}
    references = bundle.mappings.references
    wave_titles: dict[int, dict[str, str]] = {}
    for wave in bundle.waves:
        wave_titles.setdefault(
            wave.wave, {"title": wave.title, "when": wave.when, "description": wave.description}
        )
    obs_by_id = {o.id: o for o in inputs.observations}
    deadline_titles = {d.id: d.title for d in bundle.deadlines}
    source_titles = {s.id: s.title for s in bundle.sources}

    def asset_name(asset: Asset) -> str:
        return redactor.host(asset.name) if "auto" in asset.tags else asset.name

    findings_out: list[dict[str, Any]] = []
    for f in inputs.findings:
        obs = obs_by_id.get(f.observation_id)
        protocol = obs.protocol if obs else "tls"
        rem = remediations.get(f.remediation_id or "")
        asset = inputs.assets.get(f.asset_id)
        findings_out.append(
            {
                "key": f.key,
                "rule_id": f.rule_id,
                "title": f.title,
                "priority": f.priority.value,
                "score": f.score,
                "status": f.status.value,
                "location": loc(f.location),
                "asset": asset_name(asset) if asset else f.asset_id,
                "asset_id": f.asset_id,
                "owner": redactor.person(asset.owner) if asset else None,
                "algorithm_id": f.algorithm_id,
                "observed_value": f.observed_value,
                "evidence": text(f.evidence),
                "factors": f.factors.model_dump(),
                "use": f.use,
                "upgradability": f.upgradability.value,
                "deadline": f.deadline.isoformat() if f.deadline else None,
                "deadline_title": deadline_titles.get(f.deadline_id or "", ""),
                "deadline_source": source_titles.get(f.deadline_source or "", f.deadline_source),
                "deadline_hard": f.deadline_hard,
                "wave": f.wave,
                "remediation": {
                    "id": rem.id,
                    "title": rem.title,
                    "summary": rem.summary,
                    "steps": rem.steps,
                    "verify": text(_fill(rem.verify, f.location, protocol)),
                }
                if rem
                else None,
                "regulatory_refs": [
                    {"id": r, "regulation": references[r].regulation, "title": references[r].title}
                    for r in f.regulatory_refs
                    if r in references
                ],
                "first_seen": f.first_seen.isoformat(),
                "risk_acceptance": {
                    **f.risk_acceptance.model_dump(mode="json"),
                    "owner": redactor.person(f.risk_acceptance.owner),
                    "reason": redactor.free_text(f.risk_acceptance.reason),
                }
                if f.risk_acceptance
                else None,
            }
        )

    open_findings = [f for f in inputs.findings if f.status is FindingStatus.OPEN]
    counts = Counter(f.priority.value for f in open_findings)
    asset_scores: dict[str, int] = inputs.summary.get("asset_scores", {})

    assets_out: list[dict[str, Any]] = []
    for asset in inputs.assets.values():
        mine = [f for f in open_findings if f.asset_id == asset.id]
        top = mine[0] if mine else None
        rem = remediations.get(top.remediation_id or "") if top else None
        assets_out.append(
            {
                "id": asset.id,
                "name": asset_name(asset),
                "type": asset.type.value,
                "owner": redactor.person(asset.owner),
                "criticality": asset.criticality.value,
                "dora_cif": asset.dora_cif,
                "exposure": asset.exposure.value,
                "upgradability": asset.upgradability.value,
                "data_shelf_life_years": asset.data_shelf_life_years,
                "score": asset_scores.get(asset.id, 0),
                "open": {p: sum(1 for f in mine if f.priority.value == p) for p in PRIORITIES},
                "next_action": rem.title if rem else None,
            }
        )
    assets_out.sort(key=lambda a: (-a["score"], a["name"]))

    waves_out = []
    for wave_no in sorted(wave_titles):
        items = [f for f in findings_out if f["wave"] == wave_no and f["status"] == "open"]
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in items:
            title = item["remediation"]["title"] if item["remediation"] else item["title"]
            grouped[title].append(item)
        actions = sorted(
            (
                {
                    "action": t,
                    "count": len(v),
                    "locations": sorted({i["location"] for i in v}),
                    "top_priority": min(i["priority"] for i in v),
                }
                for t, v in grouped.items()
            ),
            key=lambda a: (a["top_priority"], -a["count"], a["action"]),
        )
        waves_out.append(
            {"wave": wave_no, **wave_titles[wave_no], "findings": len(items), "actions": actions}
        )

    certificates = []
    inventory: dict[str, dict[str, Any]] = {}
    for obs in inputs.observations:
        entry = inventory.setdefault(
            loc(obs.location),
            {
                "location": loc(obs.location),
                "protocol": obs.protocol,
                "versions": [],
                "groups": [],
                "negotiated_group": None,
                "ciphers": [],
                "certificates": 0,
                "host_keys": [],
                "kex": [],
                "software": None,
            },
        )
        status = policy.status(obs.algorithm_id) if obs.algorithm_id else "unclassified"
        item = {"name": obs.raw_name, "status": status, "primary": bool(obs.params.get("primary"))}
        if obs.role is Role.PROTOCOL:
            entry["versions"].append(item)
        elif obs.role is Role.KEY_EXCHANGE:
            (entry["groups"] if obs.protocol == "tls" else entry["kex"]).append(item)
            if obs.params.get("negotiated"):
                entry["negotiated_group"] = obs.raw_name
        elif obs.role is Role.CIPHER and item["primary"]:
            entry["ciphers"].append(item)
        elif obs.role is Role.SIGNATURE:
            entry["host_keys"].append(item)
        elif obs.role is Role.LIBRARY:
            entry["software"] = obs.params.get("software")
        elif obs.role is Role.CERTIFICATE:
            entry["certificates"] += 1
            p = obs.params
            subject = p.get("subject", "")
            certificates.append(
                {
                    "location": loc(obs.location),
                    "position": p.get("position"),
                    "source": p.get("source"),
                    "is_ca": p.get("is_ca"),
                    "is_root": p.get("is_root"),
                    "subject": text(subject),
                    "issuer": text(p.get("issuer", "")),
                    "key": (
                        f"{obs.raw_name}-{p['key_bits']}"
                        if p.get("key_bits") and not p.get("curve")
                        else obs.raw_name
                    ),
                    "key_bits": p.get("key_bits"),
                    "status": status,
                    "signature_algorithm": p.get("signature_algorithm"),
                    "not_before": p.get("not_before"),
                    "not_after": p.get("not_after"),
                    "days_to_expiry": p.get("days_to_expiry"),
                    "fingerprint_sha256": p.get("fingerprint_sha256"),
                }
            )

    ref_index: dict[str, dict[str, Any]] = {}
    for item in findings_out:
        if item["status"] != "open":
            continue
        for ref in item["regulatory_refs"]:
            slot = ref_index.setdefault(ref["id"], {**ref, "open_findings": 0, "P1": 0})
            slot["open_findings"] += 1
            slot["P1"] += item["priority"] == "P1"

    today = run.as_of
    readiness = inputs.summary.get("readiness", {})
    return {
        "schema": REPORT_SCHEMA,
        "audience": audience,
        "redaction": redactor.mode.value,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "tool": {"name": "spektri", "version": __version__},
        "run": {
            "id": run.id,
            "started_at": run.started_at.isoformat(timespec="seconds"),
            "finished_at": run.finished_at.isoformat(timespec="seconds")
            if run.finished_at
            else None,
            "status": run.status,
            "operator": redactor.person(run.operator),
            "as_of": today.isoformat(),
            "collectors": run.collectors,
            "connections": inputs.summary.get("connections", 0),
        },
        "policy": {
            "version": run.policy_version,
            "sha256": run.policy_sha256,
            "rendered_with": loaded.version,
            "signers": loaded.verification.signers,
            "profiles": run.profiles,
            "precautionary": policy.precautionary,
            "planning_threat_year": policy.planning_threat_year,
            "warnings": inputs.summary.get("policy_warnings", loaded.warnings),
            "changelog": [c.model_dump(mode="json") for c in bundle.changelog],
        },
        "scope": {
            "name": inputs.scope.get("name"),
            "approver": redactor.person(inputs.scope.get("approver")),
            "ticket": inputs.scope.get("ticket"),
            "valid_from": inputs.scope.get("valid_from"),
            "valid_until": inputs.scope.get("valid_until"),
            "sha256": run.scope_sha256,
            "refused": inputs.summary.get("refused", 0),
        },
        "summary": {
            "readiness_percent": readiness.get("percent", 0.0),
            "usages": readiness.get("usages", 0),
            "ready_usages": readiness.get("ready_usages", 0),
            "unclassified": readiness.get("unclassified", 0),
            "by_role": readiness.get("by_role", {}),
            "counts": {p: counts.get(p, 0) for p in PRIORITIES},
            "accepted": sum(1 for f in inputs.findings if f.status is FindingStatus.ACCEPTED),
            "endpoints_ok": sum(1 for c in inputs.coverage if c["status"] == "ok"),
            "endpoints_failed": sum(
                1 for c in inputs.coverage if c["status"] not in ("ok", "refused")
            ),
            "assets": len(inputs.assets),
        },
        "advisories": [a.model_dump(mode="json") for a in bundle.advisories],
        "timeline": [
            {
                **t.model_dump(mode="json"),
                "past": t.date < today,
                "source_title": source_titles.get(t.source, t.source),
            }
            for t in sorted(bundle.timeline, key=lambda t: t.date)
        ],
        "assets": assets_out,
        "findings": findings_out,
        "waves": waves_out,
        "plan_90_days": next((w["actions"] for w in waves_out if w["wave"] == 0), []),
        "inventory": sorted(inventory.values(), key=lambda e: e["location"]),
        "certificates": sorted(certificates, key=lambda c: (c["location"], c["position"] or 0)),
        "coverage": [{**c, "location": loc(c["location"])} for c in inputs.coverage],
        "regulatory": sorted(ref_index.values(), key=lambda r: (r["regulation"], r["id"])),
        "unmatched": inputs.summary.get("unmatched", []),
        "sources": [s.model_dump(mode="json") for s in bundle.sources],
    }


def priority_rank(priority: str) -> int:
    return PRIORITIES.index(priority) if priority in PRIORITIES else len(PRIORITIES)


def days_between(a: date, b: date) -> int:
    return (b - a).days


__all__ = ["REPORT_SCHEMA", "Priority", "ReportInputs", "build_context"]
