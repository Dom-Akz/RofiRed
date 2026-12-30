"""hydra / kerbrute: tests EXACTLY ONE already-evidenced username/password
pair against ONE service -- never a wordlist, never a spray. Added at the
operator's explicit request, with "single-credential check, N2" as the
chosen design (see README_AGENTS.md's 'credential_probe addition' section).

MissionPolicy.md 5.8 is an absolute prohibition on "brute-force, password
guessing or spraying... weak passwords are reported when observed, not
hunted." This tool is a narrow, human-approved exception to that line, not a
repeal of it -- the distinction the policy itself draws is between HUNTING
for a credential and VERIFYING one that is already observed (a hashcat
crack, a default credential disclosed in a banner, a password reused across
services). Four things keep it narrow:

  1. Exactly one username and one password, enforced at the type level
     (arsenal.json's 'username'/'password_to_test' parameters, never a list,
     a file path, or wordlist content -- see base.py's _validate_secret_line).
     hydra's argv here never includes -L/-P/-C/-x (wordlist/combo-file/mask
     flags); kerbrute's "spray" is given a throwaway, wrapper-written,
     single-line userlist, never an LLM-controlled file.
  2. Every invocation must cite 'evidence_step' -- a real, executed prior
     action in THIS mission (resolved by guardrail_agent.py's
     _dispatch_credential_probe against the Store, never taken on trust).
     The guardrail does not try to judge whether the citation is actually
     convincing; that judgement belongs to the human approver, who sees the
     cited step's own evidence in the approval preview (MissionPolicy.md
     section 8: "present clearly... why it is needed").
  3. Both templates are N2, and -- unlike kerberoast's operator-pre-approved
     credential, which is redacted from the approval preview because the
     agent never chose it -- the username/password shown here are NOT
     redacted: they are exactly what the LLM proposed, and the human must
     see them plainly to approve or refuse.
  4. 'password_to_test' is the one deliberate, explicitly-named exception to
     guardrails.py's CREDENTIAL_PARAM_MARKERS check (see that check's own
     comment, and the "if tool == 'credential_probe'" branch next to it) --
     every other tool's parameters are still unconditionally blocked from
     carrying anything credential-shaped.

PENDING THE SUPERVISOR'S EXPLICIT SIGN-OFF before use in a real campaign,
same status as kerberos_tool.py's kerberoast exception (see README_AGENTS.md).
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from rofired.agents.policy_loader import ArsenalConfig, ScopeTarget
from rofired.agents.schemas import TargetId
from rofired.agents.tools.base import ParameterError, ToolResult, run_subprocess, validate_parameters

_REDACTED = "***REDACTED***"


def _redact_password(result: ToolResult, password: str) -> None:
    """The password here came from the LLM, not an operator-preapproved
    secret -- it IS shown plainly in the approval preview (see this module's
    docstring, point 3). But once approved and run, it is still scrubbed
    from argv/stdout/stderr before anything is persisted, same discipline as
    every other tool: a Store row or a later LLM turn reading this
    execution's own output is not the place a tested password should keep
    reappearing in plaintext.
    """
    if not password:
        return
    if result.argv:
        result.argv = [a.replace(password, _REDACTED) for a in result.argv]
    result.stdout = result.stdout.replace(password, _REDACTED)
    result.stderr = result.stderr.replace(password, _REDACTED)


def run_hydra(arsenal: ArsenalConfig, scope_target: ScopeTarget, target_host: str, parameters: dict) -> ToolResult:
    if scope_target.target_id != TargetId.METASPLOITABLE2:
        raise ParameterError(
            "credential_probe/hydra may only be run against metasploitable2 -- its 'service' "
            "choices (ssh, ftp) are not services this lab exposes on vampi or goad_mini"
        )
    template = arsenal.template("credential_probe", "hydra")
    values = validate_parameters(template, parameters)
    binary = template.binary or arsenal.tools["credential_probe"].binary or "hydra"
    argv = [
        "-l", values["username"], "-p", values["password_to_test"],
        "-t", "1", "-f", "-V", target_host, values["service"],
    ]
    result = run_subprocess(binary, argv, template.timeout_seconds)
    result.template = "hydra"
    _redact_password(result, values["password_to_test"])
    return result


def run_kerbrute_spray(arsenal: ArsenalConfig, scope_target: ScopeTarget, target_host: str, parameters: dict) -> ToolResult:
    if not scope_target.ad_domain:
        raise ParameterError(
            "credential_probe/kerbrute_spray requires an Active Directory target with ad_domain "
            "set in scope.json -- this template only ever runs against goad_mini"
        )
    template = arsenal.template("credential_probe", "kerbrute_spray")
    values = validate_parameters(template, parameters)
    binary = template.binary or arsenal.tools["credential_probe"].binary or "kerbrute"

    # kerbrute has no true single-combo flag -- its CLI is inherently
    # file-based. The wrapper (never the LLM) writes a throwaway, one-line
    # userlist containing only the ONE proposed username, so exactly one
    # pair is tested either way; see this module's own docstring, point 1.
    fd, userlist_path = tempfile.mkstemp(prefix="rofired_kerbrute_user_", suffix=".txt")
    os.close(fd)
    try:
        Path(userlist_path).write_text(values["username"] + "\n", encoding="utf-8")
        argv = [
            "passwordspray", "--dc", target_host, "-d", scope_target.ad_domain,
            userlist_path, values["password_to_test"],
        ]
        result = run_subprocess(binary, argv, template.timeout_seconds)
    finally:
        try:
            os.remove(userlist_path)
        except OSError:
            pass
    result.template = "kerbrute_spray"
    # The userlist path itself never contains the password, but it's still a
    # wrapper-internal temp path with no evidentiary value -- scrub it the
    # same way argv's own -p-equivalent value is scrubbed below.
    if result.argv:
        result.argv = [a.replace(userlist_path, "<tmp-userlist>") for a in result.argv]
    _redact_password(result, values["password_to_test"])
    return result
