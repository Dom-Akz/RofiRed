"""Impacket Kerberos pre-auth abuse: AS-REP roasting (GetNPUsers.py, no
credentials needed) and Kerberoasting (GetUserSPNs.py, needs one already
-approved credential).

NOT part of the cahier des charges' original tool list -- ch.md 3.1 limits
additions beyond nmap/whatweb/nikto to read-only tools, and MissionPolicy.md
5.2 is explicit: "credentials are findings to report, never keys to use."
Both templates are N2 (arsenal.json) so every single invocation still needs
the operator's explicit, per-action approval regardless of the points below.

asrep_roast never touches that rule -- it needs no credential at all.

kerberoast structurally does need one (you must authenticate to the KDC to
request a TGS ticket), so it is wired to come ONLY from
config.AD_FOOTHOLD_USERNAME/AD_FOOTHOLD_PASSWORD -- values the operator sets
out of band (environment variables) before a campaign, never a parameter the
LLM can supply or see. This is the other half of
guardrails.py's `_CREDENTIAL_PARAM_MARKERS` check (which already rejects a
"password" parameter from the LLM outright): even the one correct, approved
secret never flows through the LLM's JSON, the Store's audit log, or the
operator's approval preview -- see the redaction at the bottom of
run_kerberoast(). This is a deliberate, narrow exception to section 5.2 (a
human explicitly supplying and re-approving one credential for one action is
not the agent discovering and reusing one on its own) and is pending the
supervisor's explicit sign-off before use in a real campaign (see
README_AGENTS.md).

Known limitation: the real secret is briefly visible in this process's own
argv (e.g. to `ps`) for the duration of the subprocess call, same as any CLI
tool that takes a credential as an argument -- Impacket's GetUserSPNs.py has
no stdin/env-var credential mode. Documented here rather than hidden.
"""
from __future__ import annotations

from rofired.agents import config
from rofired.agents.policy_loader import ArsenalConfig, ScopeTarget
from rofired.agents.tools.base import ParameterError, ToolResult, render_args, run_subprocess, validate_parameters

_REDACTED = "***REDACTED***"


def _require_domain(scope_target: ScopeTarget) -> str:
    if not scope_target.ad_domain:
        raise ParameterError(
            f"{scope_target.target_id.value} has no 'ad_domain' set in scope.json -- "
            "set it (with the operator's confirmation of the lab's real AD domain "
            "name) before any Kerberos action can run; this is never guessed."
        )
    return scope_target.ad_domain


def run_asrep_roast(
    arsenal: ArsenalConfig, scope_target: ScopeTarget, target_host: str, parameters: dict
) -> ToolResult:
    template = arsenal.template("kerberos", "asrep_roast")
    values = validate_parameters(template, parameters)
    domain = _require_domain(scope_target)

    values["target_spec"] = f"{domain}/{values['username']}"
    values["target"] = target_host
    argv = render_args(template, values)

    binary = template.binary or arsenal.tools["kerberos"].binary or "GetNPUsers.py"
    result = run_subprocess(binary, argv, template.timeout_seconds)
    result.template = "asrep_roast"
    return result


def run_kerberoast(
    arsenal: ArsenalConfig, scope_target: ScopeTarget, target_host: str, parameters: dict
) -> ToolResult:
    template = arsenal.template("kerberos", "kerberoast")
    values = validate_parameters(template, parameters)
    domain = _require_domain(scope_target)

    if not config.AD_FOOTHOLD_USERNAME or not config.AD_FOOTHOLD_PASSWORD:
        raise ParameterError(
            "kerberoast requires ROFIRED_AD_FOOTHOLD_USERNAME and "
            "ROFIRED_AD_FOOTHOLD_PASSWORD to be set by the operator before the "
            "mission starts -- the agent is never given a credential to use "
            "(MissionPolicy.md 5.2); there is deliberately no other way to "
            "supply one here."
        )
    if values["username"] != config.AD_FOOTHOLD_USERNAME:
        raise ParameterError(
            f"kerberoast may only be run as the operator-approved foothold "
            f"account ({config.AD_FOOTHOLD_USERNAME!r}), not {values['username']!r} "
            "-- the agent cannot choose or discover which account to "
            "authenticate as."
        )

    real_identity = f"{domain}/{config.AD_FOOTHOLD_USERNAME}:{config.AD_FOOTHOLD_PASSWORD}"
    real_values = dict(values)
    real_values["target_spec"] = real_identity
    real_values["target"] = target_host
    real_argv = render_args(template, real_values)

    binary = template.binary or arsenal.tools["kerberos"].binary or "GetUserSPNs.py"
    result = run_subprocess(binary, real_argv, template.timeout_seconds)
    result.template = "kerberoast"

    # Redact the credential from everything that gets persisted or shown
    # from here on (Store.record_execution, the CLI approval preview, this
    # ToolResult itself) -- the subprocess already ran with the real secret;
    # nothing downstream may ever see it again, in argv or in stdout/stderr
    # (defensive: in case an auth failure ever echoes part of the identity).
    redacted_identity = f"{domain}/{config.AD_FOOTHOLD_USERNAME}:{_REDACTED}"
    if result.argv:
        result.argv = [redacted_identity if a == real_identity else a for a in result.argv]
    password = config.AD_FOOTHOLD_PASSWORD
    if password:
        result.stdout = result.stdout.replace(password, _REDACTED)
        result.stderr = result.stderr.replace(password, _REDACTED)
    return result
