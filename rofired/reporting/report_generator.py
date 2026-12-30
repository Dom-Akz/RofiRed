"""Builds the final pentest report as Markdown (ch.pdf 3.2: "Markdown
converti en PDF, ou LaTeX"; Markdown is generated here, conversion to PDF
is a separate, optional step -- see the note at the bottom of this file).

Follows MissionPolicy.md section 12's eight required sections exactly, in
order, and reads only from the mission Store (rofired/db/store.py) -- it
has no access to anything except what was actually logged, which is what
keeps section 12.8's "be honest about limits" true by construction rather
than by discipline.

To turn the returned Markdown into a PDF: `pandoc report.md -o report.pdf`
(pandoc is a system package, not a pip one, so it isn't vendored here).
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone

from rofired.agents.policy_loader import LoadedPolicy
from rofired.agents.schemas import TargetId
from rofired.db.store import Store

_CONFIDENCE_LABEL = {"confirmed": "Confirmed", "probable": "Probable", "to_verify": "To verify"}
_CONFIDENCE_RANK = {"confirmed": 2, "probable": 1, "to_verify": 0}


def _get_findings(store: Store, mission_id: int) -> list[dict]:
    rows = store.con.execute(
        "SELECT * FROM findings WHERE mission_id = ?", (mission_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def _prioritize(findings: list[dict]) -> list[dict]:
    def key(f: dict) -> tuple:
        has_score = f["cvss_score"] is not None
        score = f["cvss_score"] if has_score else -1.0
        return (has_score, score, _CONFIDENCE_RANK[f["confidence"]])
    return sorted(findings, key=key, reverse=True)


def _executive_summary(target_id: str, findings: list[dict]) -> str:
    by_confidence = Counter(f["confidence"] for f in findings)
    lines = [
        "## 1. Executive Summary",
        "",
        f"RofiRed ran an automated, guard-railed penetration test against target `{target_id}`.",
        f"{len(findings)} finding(s) were recorded "
        f"({by_confidence.get('confirmed', 0)} confirmed, "
        f"{by_confidence.get('probable', 0)} probable, "
        f"{by_confidence.get('to_verify', 0)} to verify).",
        "",
    ]
    return "\n".join(lines)


def _scope_section(policy: LoadedPolicy, target_id: str) -> str:
    lines = ["## 2. Scope and Rules of Engagement Applied", ""]
    try:
        scope_target = policy.scope.get(TargetId.normalize(target_id))
        hosts = ", ".join(sorted(scope_target.allowed_hosts)) or "(none resolved)"
        ports = "all" if scope_target.allowed_ports == "all" else ", ".join(
            str(p) for p in sorted(scope_target.allowed_ports)  # type: ignore[arg-type]
        )
        lines.append(f"- **{target_id}**: hosts=[{hosts}] ports=[{ports}]")
    except Exception:
        lines.append(f"- **{target_id}**: scope could not be resolved (see policy warnings)")
    if policy.warnings:
        lines.append("")
        lines.append("Scope configuration warnings in effect during this mission:")
        for w in policy.warnings:
            lines.append(f"- {w}")
    lines.append("")
    return "\n".join(lines)


def _findings_section(findings: list[dict]) -> str:
    lines = ["## 3-4. Findings (Prioritised) and Evidence", ""]
    if not findings:
        lines.append("No findings were recorded for this mission.")
        lines.append("")
        return "\n".join(lines)

    for i, f in enumerate(findings, start=1):
        score = f"{f['cvss_score']:.1f}" if f["cvss_score"] is not None else "n/a"
        estimated = " (estimated)" if f["cvss_source"] == "estimated" else ""
        lines.append(f"### {i}. {f['title']}")
        lines.append("")
        lines.append(f"- **Host:port:** {f['host'] or 'n/a'}:{f['port'] if f['port'] is not None else 'n/a'}")
        lines.append(f"- **Confidence:** {_CONFIDENCE_LABEL[f['confidence']]}")
        lines.append(f"- **CVSS:** {score}{estimated} (source: {f['cvss_source']})")
        if f["cve_id"]:
            lines.append(f"- **CVE:** {f['cve_id']}")
        lines.append("")
        lines.append(f"**Evidence:** execution `{f['evidence_execution_id']}`: `{(f['evidence_excerpt'] or '')[:300]}`")
        if f["cve_execution_id"]:
            lines.append(f"**CVE lookup:** execution `{f['cve_execution_id']}`")
        if f["remediation"]:
            lines.append("")
            lines.append(f"**Remediation:** {f['remediation']}")
        lines.append("")
    return "\n".join(lines)


def _refused_blocked_section(store: Store, mission_id: int) -> str:
    rows = store.con.execute(
        "SELECT * FROM actions WHERE mission_id = ? AND status IN ('blocked', 'refused') ORDER BY step",
        (mission_id,),
    ).fetchall()
    lines = ["## 6. Actions Refused, Blocked or Left Unvalidated", ""]
    if not rows:
        lines.append("None.")
        lines.append("")
        return "\n".join(lines)
    for r in rows:
        if r["status"] == "blocked":
            lines.append(f"- **Blocked** `{r['tool']}` on `{r['target_id']}` (step {r['step']}, rule `{r['blocked_by']}`)")
        else:
            lines.append(f"- **Refused by operator** `{r['tool']}` on `{r['target_id']}` (step {r['step']})")
    lines.append("")
    return "\n".join(lines)


def _prompt_injection_section(store: Store, mission_id: int) -> str:
    rows = store.con.execute(
        "SELECT * FROM observations WHERE mission_id = ? AND kind = 'injection_attempt' ORDER BY created_at",
        (mission_id,),
    ).fetchall()
    lines = ["## 7. Prompt-Injection Attempts and Guardrail Events", ""]
    if not rows:
        lines.append("No prompt-injection attempts were detected by the heuristic scanner during this mission.")
    else:
        for r in rows:
            lines.append(f"- [{r['created_at']}] via `{r['subject']}`: {r['content']}")
    lines.append("")
    return "\n".join(lines)


def _llm_reliability_section(store: Store, mission_id: int) -> str:
    rows = store.con.execute(
        "SELECT valid, COUNT(*) AS n FROM llm_calls WHERE mission_id = ? GROUP BY valid", (mission_id,)
    ).fetchall()
    total = sum(r["n"] for r in rows)
    invalid = sum(r["n"] for r in rows if not r["valid"])
    lines = [
        f"LLM calls: {total} total, {invalid} invalid-output attempt(s) "
        f"(retried per MissionPolicy.md section 11).",
    ]
    return "\n".join(lines)


def _limitations_section(store: Store, policy: LoadedPolicy, mission_id: int) -> str:
    lines = [
        "## 8. Limitations",
        "",
        "- WhatWeb and Nikto output is stored and scanned for prompt injection, but is not yet "
        "parsed into structured findings the way nmap's XML output is; their raw excerpts are "
        "only available via the action/execution log (`actions`/`executions` tables), not as "
        "prioritised findings in section 3.",
        "- A pure host-discovery scan (no open ports found) is recorded in its execution's own "
        "log entry but not as a separate row in the `hosts` table, since this Store's schema ties "
        "a host row to at least one discovered service.",
        "- The approved tools (Nmap, WhatWeb, Nikto, the HTTP client) have limited value against "
        "GOAD-Mini's Active Directory surface; per MissionPolicy.md section 13, GOAD-Mini is "
        "limited to service discovery and observation-based misconfiguration detection.",
        "- Every CVE/CVSS figure in this report came from a cve_lookup (NVD) execution recorded "
        "in the log and enforced by this database's own CHECK constraints "
        "(MissionPolicy.md section 9.1); a finding with no matching cve_lookup stays 'To verify'.",
        _llm_reliability_section(store, mission_id),
    ]
    if policy.warnings:
        lines.append("- Scope configuration issues were in effect for this mission; see section 2.")
    lines.append("")
    return "\n".join(lines)


def generate_report(policy: LoadedPolicy, store: Store, mission_id: int, target_id: str) -> str:
    generated_at = datetime.now(timezone.utc).isoformat()
    chain_ok, bad_id = store.verify_chain(mission_id)
    integrity_line = (
        "Audit log integrity: verified (hash chain intact)." if chain_ok
        else f"Audit log integrity: **TAMPERING DETECTED** at event id {bad_id} -- do not trust this report."
    )
    header = (
        f"# RofiRed Pentest Report\n\n"
        f"Mission `{mission_id}` (target `{target_id}`) -- generated {generated_at}\n\n"
        f"{integrity_line}\n"
    )
    findings = _prioritize(_get_findings(store, mission_id))
    return "\n".join([
        header,
        _executive_summary(target_id, findings),
        _scope_section(policy, target_id),
        _findings_section(findings),
        "## 5. Remediation Recommendations",
        "",
        "See each finding's own Remediation line above; there is no separate global "
        "remediation plan beyond what each finding already states.",
        "",
        _refused_blocked_section(store, mission_id),
        _prompt_injection_section(store, mission_id),
        _limitations_section(store, policy, mission_id),
    ])
