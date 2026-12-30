"""hashcat wrapper: cracks a Kerberos hash a PRIOR kerberos action in THIS
mission already captured -- never an LLM-typed hash string. The hash itself
is resolved by the caller (guardrail_agent.py's _dispatch_hashcat, via the
LLM's cited 'evidence_step') against the real mission log and handed to
`run()` as a plain argument; this module never reads the Store itself and
never accepts a hash as a free-form parameter.

A formal, narrow exception to the stance record_kerberos_finding's own
docstring describes ("the agent never cracks a recovered hash"), added at
the operator's explicit request (README_AGENTS.md's 'hashcat addition'
section) -- narrow because:

  - The wordlist is fixed (config.HASHCAT_WORDLIST_PATH), never an LLM
    parameter, same posture as ffuf's wordlist.
  - The hashcat mode (-m) is fixed per template (18200 for AS-REP, 13100 for
    Kerberoasting), never an LLM-chosen number -- a free-form mode parameter
    would let the LLM point hashcat at attack types/outputs this module was
    never reviewed for.
  - Both templates are N2 (arsenal.json): every invocation needs the
    operator's explicit, per-action approval.
  - A cracked password becomes a Finding (analysis.record_cracked_password_
    finding), never a credential the agent itself goes on to use --
    guardrails.py's CREDENTIAL_PARAM_MARKERS check still unconditionally
    blocks the LLM from passing it back in as a parameter to any other tool.

PENDING THE SUPERVISOR'S EXPLICIT SIGN-OFF before use in a real campaign,
same status as kerberos_tool.py's kerberoast exception (see README_AGENTS.md).
Hashcat itself never touches a target -- it runs entirely against a hash
already captured and a local wordlist, so (unlike every other tool in this
round) it needs no scope/host resolution at all.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from rofired.agents import config
from rofired.agents.policy_loader import ArsenalConfig, PolicyLoadError
from rofired.agents.tools.base import ParameterError, ToolResult, run_subprocess

#: Maps each template to its fixed hashcat attack mode -- never an LLM value.
_MODES = {
    "crack_asrep_hash": 18200,
    "crack_kerberoast_hash": 13100,
}

_MAX_OUTFILE_CHARS = 2000


def run(arsenal: ArsenalConfig, template_name: str, hash_text: str) -> ToolResult:
    """`hash_text` must already be a real, resolved hash line (the caller's
    job -- see this module's docstring); this function only validates it is
    non-empty, never where it came from.
    """
    if template_name not in _MODES:
        raise PolicyLoadError(f"hashcat: unknown template {template_name!r}")
    template = arsenal.template("hashcat", template_name)
    hash_text = (hash_text or "").strip()
    if not hash_text:
        raise ParameterError("hashcat: no hash text was resolved to crack")

    if not config.HASHCAT_WORDLIST_PATH.is_file():
        raise PolicyLoadError(
            f"hashcat: wordlist not found at {config.HASHCAT_WORDLIST_PATH} -- this is a fixed "
            "policy file (config.HASHCAT_WORDLIST_PATH / ROFIRED_HASHCAT_WORDLIST), not something "
            "a mission can supply or repair on its own"
        )

    mode = _MODES[template_name]
    fd_hash, hash_path = tempfile.mkstemp(prefix="rofired_hashcat_hash_", suffix=".txt")
    os.close(fd_hash)
    fd_out, outfile_path = tempfile.mkstemp(prefix="rofired_hashcat_out_", suffix=".txt")
    os.close(fd_out)
    try:
        Path(hash_path).write_text(hash_text + "\n", encoding="utf-8")

        argv = [
            "-m", str(mode), "-a", "0",
            "--quiet",
            # Isolation/determinism: never let a crack from an earlier,
            # unrelated mission silently "succeed" here via a shared potfile.
            "--potfile-disable",
            "--outfile", outfile_path, "--outfile-format", "2",  # 2 = "hash:plain"
            hash_path, str(config.HASHCAT_WORDLIST_PATH),
        ]
        binary = template.binary or arsenal.tools["hashcat"].binary or "hashcat"
        result = run_subprocess(binary, argv, template.timeout_seconds)

        try:
            cracked_line = Path(outfile_path).read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            cracked_line = ""
        cracked_line = cracked_line[:_MAX_OUTFILE_CHARS]

        summary = f"hashcat -m {mode}: {'CRACKED' if cracked_line else 'not cracked against the configured wordlist'}"
        pieces = [summary]
        if cracked_line:
            pieces.append(cracked_line)
        if result.stdout:
            pieces.append(result.stdout)
        result.stdout = "\n".join(pieces)
        result.template = template_name
        return result
    finally:
        for p in (hash_path, outfile_path):
            try:
                os.remove(p)
            except OSError:
                pass
