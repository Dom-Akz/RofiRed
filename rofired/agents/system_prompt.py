"""Builds the system prompt sent to the local LLM: MissionPolicy.md verbatim
(the binding rules, section-by-section) plus a compact, generated summary
of the current arsenal and scope, so the model always sees the arsenal
templates it is actually allowed to use today, not a stale description.

MissionPolicy.md is loaded from disk and included unmodified -- it is the
one document in this whole system a running mission must never be allowed
to paraphrase, summarise or "helpfully" shorten.
"""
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


def _param_hint(name: str, spec: dict) -> str:
    ptype = spec.get("type", "?")
    bounds = ""
    if ptype == "int":
        lo, hi = spec.get("min"), spec.get("max")
        if lo is not None or hi is not None:
            bounds = f" {lo if lo is not None else '?'}-{hi if hi is not None else '?'}"
    elif ptype == "enum":
        bounds = f" one of {spec.get('values', [])}"
    required = "default" not in spec
    status = "REQUIRED" if required else f"optional, default={spec['default']!r}"
    return f"{name} ({ptype}{bounds}, {status})"


def _example_value(spec: dict):
    if "default" in spec:
        return spec["default"]
    ptype = spec.get("type")
    if ptype == "int":
        return spec.get("min", 1)
    if ptype == "port_list":
        return "80,443"
    if ptype == "enum":
        vals = spec.get("values") or ["..."]
        return vals[0]
    if ptype in ("safe_token", "url_segment"):
        return "example"
    if ptype == "json_object":
        return {"...": "..."}
    return "..."


def _example_parameters_json(tmpl_name: str, schema: dict) -> str:
    example = {"template": tmpl_name}
    for name, spec in schema.items():
        example[name] = _example_value(spec)
    return json.dumps(example)


#: man_page/cve_lookup are runtime-mediated meta-tools, evaluated by their own
#: guardrails.py methods (_evaluate_man_page/_evaluate_cve_lookup) *before*
#: the generic "every action needs parameters.template" check is ever
#: reached -- the "read"/"lookup" templates arsenal.json declares for them
#: exist only so the tool wrapper itself has a level/timeout, not as
#: something the LLM ever supplies. Their real parameter shape is the
#: hand-written note appended after this loop (_MAN_PAGE_ALLOWED_KEYS /
#: _CVE_LOOKUP_ALLOWED_KEYS in guardrails.py do not include "template" at
#: all); showing the generic {"template": "read"}-shaped example for them
#: here would be actively wrong -- guaranteed to be rejected.
_NO_TEMPLATE_KEY_TOOLS = {"man_page", "cve_lookup", "record_finding"}


def _arsenal_summary(policy: LoadedPolicy) -> str:
    lines = [
        "Available tools and templates (arsenal.json). Every action's 'parameters' object MUST "
        "include the literal key \"template\" set to one of the template names below, as a "
        "sibling of that template's own parameters in the SAME object -- even when a template "
        "needs no other parameter, parameters is {\"template\": \"<name>\"}, NEVER {}. "
        "Each template line below gives the exact 'parameters' object to send. "
        "The only exceptions are 'man_page' and 'cve_lookup', below: neither one ever takes a "
        "'template' key -- see their own lines at the end of this list for their real shape."
    ]
    for tool_name, entry in sorted(policy.arsenal.tools.items()):
        if tool_name in _NO_TEMPLATE_KEY_TOOLS:
            continue
        lines.append(f"- {tool_name}:")
        for tmpl_name, tmpl in sorted(entry.templates.items()):
            schema = tmpl.parameters or {}
            hints = ", ".join(_param_hint(n, s) for n, s in schema.items()) or "(no other parameters)"
            lines.append(f"    - {tmpl_name!r} (level {tmpl.level.value}): {hints}")
            lines.append(f"      parameters = {_example_parameters_json(tmpl_name, schema)}")
            if tmpl.description:
                lines.append(f"      {tmpl.description}")
        if tool_name == "http_client":
            lines.append(
                "    (http_client only: 'path' is always available, e.g. parameters={'template': 'get', "
                "'path': '/users/v1'}. Where a template lists 'json_body', that is the ONLY way to send a "
                "request body -- there is no 'data' or other free-form key; json_body must be a JSON "
                "object, must never contain a password/token/credential-looking field (MissionPolicy.md "
                "5.2 -- a discovered credential is reported, never reused as a parameter), and single "
                "record probes only, never a bulk/looped collection.)"
            )
    lines.append("- man_page: parameters={'tool': <one of the tool names above>}, level N0")
    lines.append("- cve_lookup: parameters={'cve_id': ...} OR {'product': ..., 'version': ...}, level N0")
    lines.append(
        "- record_finding: level N0. The only way to make something you observed count as a Finding in "
        "the report -- a CVE match from cve_lookup becomes one automatically, and so does a cracked "
        "Kerberos hash, but anything else (e.g. an endpoint exposing data it shouldn't, a missing access "
        "check, a weak-looking credential you merely *saw*) only becomes a Finding if you record it this "
        "way. Do this as soon as you notice something, not just when finishing. "
        "parameters={'evidence_step': <step number of a PRIOR action in THIS mission that actually ran "
        "and whose real output is your evidence -- section 9.1: no evidence, no finding>, "
        "'title': '...', 'category': '...' (optional, e.g. an OWASP API Top 10 name), "
        "'confidence': 'confirmed' | 'probable' | 'to_verify' (section 9.2), "
        "'description': '...' (why this is a finding), 'remediation': '...' (optional)}. "
        "Never include a 'cve_id' or 'cvss_score' here -- those only ever come from an actual cve_lookup "
        "result (section 9.1), so cite cve_lookup's own step instead and let correlate_cve_findings handle "
        "it. Never put a password, token or other credential value in any of these fields -- describe the "
        "exposure, don't carry it (section 5.2)."
    )
    return "\n".join(lines)


def _scope_summary(policy: LoadedPolicy) -> str:
    lines = ["Current scope (scope.json, after the stricter intersection rule is applied):"]
    for target_id, scope_target in sorted(policy.scope.targets.items(), key=lambda kv: kv[0].value):
        hosts = ", ".join(sorted(scope_target.allowed_hosts)) or "(NONE -- unusable until fixed)"
        ports = "all" if scope_target.allowed_ports == "all" else ", ".join(
            str(p) for p in sorted(scope_target.allowed_ports)  # type: ignore[arg-type]
        )
        lines.append(f"- {target_id.value}: hosts=[{hosts}] ports=[{ports}]")
    if policy.warnings:
        lines.append("Known scope warnings (do not try to work around these, tell the operator instead):")
        for w in policy.warnings:
            lines.append(f"  * {w}")
    return "\n".join(lines)


#: Real mission transcript: the model proposed `{"decision": "run_action",
#: "tool": "finish", ...}` to end the mission -- there is no tool named
#: "finish" in the arsenal, so the guardrails blocked it (rule G05, "not in
#: the arsenal manifest") exactly as they should for any unknown tool name.
#: The model's *intent* was right, only the encoding was wrong: "finish" and
#: "stop" are two of the four `decision` values in the schema below, set
#: directly on the top-level `decision` field -- never proposed as a `tool`
#: via `run_action`. Nothing before this fix ever said that in words; the
#: bare enum list at the bottom of the prompt was the model's only source
#: for what "finish" even meant, and it guessed wrong.
_DECISION_FIELD_GUIDE = (
    "How to use the top-level 'decision' field (four values, choose exactly one -- "
    "never invent a tool named 'finish' or 'stop', there is no such tool):\n"
    "- 'run_action': run one of the arsenal tools listed above. Must include 'tool' "
    "(one of the names above), 'target_id', 'level', and 'parameters'.\n"
    "- 'request_approval': same shape as run_action (needs 'tool' and 'target_id'), but "
    "used when you are deliberately asking a human to approve something the guardrails "
    "might otherwise auto-clear -- most actions should just be run_action and let the "
    "guardrails compute the real level themselves.\n"
    "- 'finish': the mission is complete -- all useful recon is done, findings are "
    "recorded, and there is nothing left worth running. Set ONLY 'decision': 'finish' and "
    "'justification'; leave 'tool' and 'target_id' out (null). This is how you end a "
    "mission successfully -- do NOT propose run_action with tool='finish', that tool does "
    "not exist and will always be blocked.\n"
    "- 'stop': abort the mission early for a reason other than being done (e.g. you "
    "genuinely cannot proceed within scope/policy). Set ONLY 'decision': 'stop' and "
    "'justification' (shown as the mission's stop reason); leave 'tool' and 'target_id' "
    "out (null). Do NOT propose run_action with tool='stop' either."
)


def build_system_prompt(policy: LoadedPolicy) -> str:
    return (
        policy.mission_policy_text
        + "\n\n---\n\n"
        + "## Runtime appendix (generated, not part of MissionPolicy.md itself)\n\n"
        + _arsenal_summary(policy)
        + "\n\n"
        + _scope_summary(policy)
        + "\n\n"
        + _DECISION_FIELD_GUIDE
        + "\n\nYou must answer only with a single JSON object matching this schema "
          "(MissionPolicy.md section 11):\n"
        + json.dumps(RESPONSE_SCHEMA, indent=2)
        + "\n\nNo text outside the JSON object. No markdown code fences."
    )
