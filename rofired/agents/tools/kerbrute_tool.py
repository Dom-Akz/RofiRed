"""kerbrute userenum: read-only Kerberos pre-auth username enumeration
against the KDC (goad_mini only). No password is ever sent -- kerbrute's
userenum mode just checks which of a list of candidate names get a
"principal unknown" vs. a real pre-auth response, the same read-only
exception category as nmap/whatweb/nikto/ffuf, not the heavier
'credential_probe' bar.

kerbrute's *password*-bearing "passwordspray" mode lives in
credential_probe_tool.py under the 'credential_probe' arsenal tool, not
here, precisely so the two are never confused at a glance: this module can
never send a password anywhere.

The candidate-username list is fixed (config.KERBRUTE_USERLIST_PATH), never
an LLM parameter, same posture as ffuf's wordlist.
"""
from __future__ import annotations

from rofired.agents import config
from rofired.agents.policy_loader import ArsenalConfig, PolicyLoadError, ScopeTarget
from rofired.agents.tools.base import ParameterError, ToolResult, run_subprocess, validate_parameters


def run_userenum(arsenal: ArsenalConfig, scope_target: ScopeTarget, target_host: str, parameters: dict) -> ToolResult:
    if not scope_target.ad_domain:
        raise ParameterError(
            "kerbrute/userenum requires an Active Directory target with ad_domain set in "
            "scope.json -- this template only ever runs against goad_mini"
        )
    if not config.KERBRUTE_USERLIST_PATH.is_file():
        raise PolicyLoadError(
            f"kerbrute/userenum: candidate-username list not found at "
            f"{config.KERBRUTE_USERLIST_PATH} -- this is a fixed policy file "
            "(config.KERBRUTE_USERLIST_PATH / ROFIRED_KERBRUTE_USERLIST), not something a "
            "mission can supply or repair on its own"
        )
    template = arsenal.template("kerbrute", "userenum")
    validate_parameters(template, parameters)
    binary = template.binary or arsenal.tools["kerbrute"].binary or "kerbrute"
    argv = ["userenum", "--dc", target_host, "-d", scope_target.ad_domain, str(config.KERBRUTE_USERLIST_PATH)]
    result = run_subprocess(binary, argv, template.timeout_seconds)
    result.template = "userenum"
    return result
