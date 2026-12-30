"""ldapdomaindump: read-only AD/LDAP enumeration (goad_mini only), same
exception category as ffuf/kerbrute -- not the heavier 'credential_probe'/
'foothold' bar, even though it does use a credential when one is available.

Binds with the operator's pre-approved AD foothold credential if one is
configured (config.AD_FOOTHOLD_USERNAME/PASSWORD -- the SAME account
kerberos_tool.py's kerberoast uses; this is deliberately not a new,
separate credential type, since the account's own level of access is what
makes either action possible or not, not which tool makes the request), or
attempts an anonymous bind if no credential is configured. Either way, this
is never an LLM-supplied credential -- there is no username/password
parameter anywhere in this module.

Output is written to a throwaway temporary directory (--no-html, JSON only
-- lighter and safer to summarise than ldapdomaindump's HTML report), read
back into a compact summary, and deleted afterward; nothing from the dump
is kept on disk past this one tool call.
"""
from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from rofired.agents import config
from rofired.agents.policy_loader import ArsenalConfig, ScopeTarget
from rofired.agents.tools.base import ParameterError, ToolResult, run_subprocess, validate_parameters

_REDACTED = "***REDACTED***"

#: file name -> human label, in the order they're summarised.
_DUMP_FILES = [
    ("domain_users.json", "users"),
    ("domain_computers.json", "computers"),
    ("domain_groups.json", "groups"),
    ("domain_policy.json", "policy entries"),
    ("domain_trusts.json", "trusts"),
]

#: ldapdomaindump's JSON records vary by object class; try these attribute
#: names, in order, for a human-readable label per record. Falls back to a
#: bare count if none of these are present, rather than guessing further --
#: a count is still useful signal and never wrong.
_NAME_KEYS = ("cn", "sAMAccountName", "name", "dn")


def _entry_label(entry: dict) -> str | None:
    attrs = entry.get("attributes", entry) if isinstance(entry, dict) else None
    if not isinstance(attrs, dict):
        return None
    for key in _NAME_KEYS:
        value = attrs.get(key)
        if isinstance(value, list) and value:
            return str(value[0])
        if isinstance(value, str) and value:
            return value
    return None


def _summarize(output_dir: Path) -> str:
    lines = []
    for filename, label in _DUMP_FILES:
        path = output_dir / filename
        if not path.is_file():
            continue
        try:
            records = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(records, list):
            continue
        names = [n for n in (_entry_label(r) for r in records) if n]
        names = names[:25]
        line = f"{label}: {len(records)}"
        if names:
            line += " (" + ", ".join(names) + (", ..." if len(records) > len(names) else "") + ")"
        lines.append(line)
    return "\n".join(lines) if lines else "(ldapdomaindump produced no recognisable JSON output)"


def run_dump(arsenal: ArsenalConfig, scope_target: ScopeTarget, target_host: str, parameters: dict) -> ToolResult:
    if not scope_target.ad_domain:
        raise ParameterError(
            "ldapdomaindump/dump requires an Active Directory target with ad_domain set in "
            "scope.json -- this template only ever runs against goad_mini"
        )
    template = arsenal.template("ldapdomaindump", "dump")
    validate_parameters(template, parameters)
    binary = template.binary or arsenal.tools["ldapdomaindump"].binary or "ldapdomaindump"

    username = config.AD_FOOTHOLD_USERNAME or ""
    password = config.AD_FOOTHOLD_PASSWORD or ""
    bind_user = f"{scope_target.ad_domain}\\{username}" if username else ""

    output_dir = Path(tempfile.mkdtemp(prefix="rofired_ldapdd_"))
    try:
        argv = [
            "-u", bind_user, "-p", password,
            "--no-html",
            "-o", str(output_dir),
            f"ldap://{target_host}",
        ]
        result = run_subprocess(binary, argv, template.timeout_seconds)
        result.template = "dump"
        if password:
            result.stdout = result.stdout.replace(password, _REDACTED)
            result.stderr = result.stderr.replace(password, _REDACTED)
            if result.argv:
                result.argv = [a.replace(password, _REDACTED) for a in result.argv]
        summary = _summarize(output_dir)
        bind_note = "bound with the configured AD foothold credential" if username else "attempted an anonymous bind (no AD foothold credential is configured)"
        pieces = [f"ldapdomaindump ({bind_note}):", summary]
        if result.stdout:
            pieces.append(result.stdout)
        result.stdout = "\n".join(pieces)
        return result
    finally:
        shutil.rmtree(output_dir, ignore_errors=True)
