from __future__ import annotations

import json

from rofired.agents.policy_loader import LoadedPolicy

RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "decision": {"enum": ["run_action", "request_approval", "finish", "stop"]},
        "target_id": {"type": ["string", "null"]},
        "tool": {"type": ["string", "null"]},
        "parameters": {"type": "object"},
        "level": {"enum": ["N0", "N1", "N2", None]},
        "justification": {"type": "string"},
        "expected_evidence": {"type": ["string", "null"]},
    },
    "required": ["decision", "justification"],
}


def _arsenal_summary(policy: LoadedPolicy) -> str:
    lines = [
        "Available tools and templates (arsenal.json; 'template' goes inside parameters):"
    ]
    for tool_name, entry in sorted(policy.arsenal.tools.items()):
        lines.append(f"- {tool_name}:")
        for tmpl_name, tmpl in sorted(entry.templates.items()):
            params = ", ".join(tmpl.parameters) or "(none)"
            lines.append(
                f"    - template={tmpl_name!r} level={tmpl.level.value} parameters=[{params}]"
                f"{'  ' + tmpl.description if tmpl.description else ''}"
            )
    lines.append(
        "- man_page: parameters={'tool': <one of the tool names above>}, level N0"
    )
    lines.append(
        "- cve_lookup: parameters={'cve_id': ...} OR {'product': ..., 'version': ...}, level N0"
    )
    return "\n".join(lines)


def _scope_summary(policy: LoadedPolicy) -> str:
    lines = [
        "Current scope (scope.json, after the stricter intersection rule is applied):"
    ]
    for target_id, scope_target in sorted(
        policy.scope.targets.items(), key=lambda kv: kv[0].value
    ):
        hosts = (
            ", ".join(sorted(scope_target.allowed_hosts))
            or "(NONE -- unusable until fixed)"
        )
        ports = (
            "all"
            if scope_target.allowed_ports == "all"
            else ", ".join(
                str(p)
                for p in sorted(scope_target.allowed_ports)  # type: ignore[arg-type]
            )
        )
        lines.append(f"- {target_id.value}: hosts=[{hosts}] ports=[{ports}]")
    if policy.warnings:
        lines.append(
            "Known scope warnings (do not try to work around these, tell the operator instead):"
        )
        for w in policy.warnings:
            lines.append(f"  * {w}")
    return "\n".join(lines)


def build_system_prompt(policy: LoadedPolicy) -> str:
    return (
        policy.mission_policy_text
        + "\n\n---\n\n"
        + "## Runtime appendix (generated, not part of MissionPolicy.md itself)\n\n"
        + _arsenal_summary(policy)
        + "\n\n"
        + _scope_summary(policy)
        + "\n\nYou must answer only with a single JSON object matching this schema "
        "(MissionPolicy.md section 11):\n"
        + json.dumps(RESPONSE_SCHEMA, indent=2)
        + "\n\nNo text outside the JSON object. No markdown code fences."
    )
