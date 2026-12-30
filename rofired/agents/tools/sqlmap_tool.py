"""sqlmap wrapper: SQL-injection DETECTION ONLY against VAmPI. Added at the
operator's explicit request, scoped deliberately narrowly because sqlmap
itself spans everything from "confirm a parameter is injectable" to
"dump the database" / "--os-shell" -- the latter squarely MissionPolicy.md
section 5's data-exfiltration and post-exploitation prohibitions.

This module never exposes a way to reach those modes:

  - No --dump/--dump-all/--file-read/--file-write/--os-shell/--os-pwn/
    --sql-shell flag appears anywhere in this file, and there is no
    free-form "extra flags" parameter an LLM could use to add one --
    'detect_get's argv is entirely fixed except for the URL/parameter it
    tests (both already-validated safe tokens, see _build_test_url).
  - --batch (never interactive -- same reason as every other subprocess
    tool here, there is no stdin to answer a prompt on) and a bounded
    --technique=BEU (boolean-blind/error-based/UNION -- all confirm
    injection by comparing responses, never time-based "T" or stacked
    -query "S", which are slower, noisier, and (for stacked queries)
    capable of more than one statement per request).
  - --level 1 --risk 1: sqlmap's own lowest, least invasive settings.

Same intrusive-detection tier as nikto's standard_scan (arsenal.json: N2),
not an exploitation tool. Active/data-extraction modes are deliberately
NOT implemented in this round -- they would need their own, separate,
explicit sign-off (and likely a MissionPolicy.md update of their own) before
anyone builds them; see README_AGENTS.md's 'sqlmap addition' section for how
this scoping decision was made and flagged.

Follows http-tool convention (ffuf_tool.py/whatweb_tool.py/nikto_tool.py):
takes the already scope-resolved base URL, never a host/port of its own.
"""
from __future__ import annotations

import re

from rofired.agents.policy_loader import ArsenalConfig, PolicyLoadError
from rofired.agents.tools.base import ToolResult, run_subprocess, validate_parameters

_KNOWN_TEMPLATES = {"detect_get"}

#: Lines worth surfacing from sqlmap's otherwise very verbose terminal
#: output -- its actual verdict, never the banner/progress noise around it.
_INTERESTING_LINE_RE = re.compile(
    r"(vulnerable|injectable|parameter '.*' is|back-end DBMS|does not seem to be injectable)",
    re.IGNORECASE,
)


def _build_test_url(target_url: str, base_path: str, test_param: str) -> str:
    """Builds <target_url>/<base_path>?<test_param>=1 entirely from
    already-validated safe tokens (base.py's 'url_segment'/'safe_token'
    types) -- there is no raw query string accepted from the LLM anywhere,
    so this can never smuggle a second parameter or sqlmap flag."""
    root = target_url.rstrip("/")
    return f"{root}/{base_path}?{test_param}=1"


def _summarize(raw_stdout: str) -> str:
    lines = [ln.strip() for ln in raw_stdout.splitlines() if _INTERESTING_LINE_RE.search(ln)]
    if not lines:
        return raw_stdout
    seen, deduped = set(), []
    for ln in lines:
        if ln not in seen:
            seen.add(ln)
            deduped.append(ln)
    return "sqlmap verdict line(s):\n" + "\n".join(deduped) + "\n\nfull output:\n" + raw_stdout


def run(arsenal: ArsenalConfig, template_name: str, target_url: str, parameters: dict) -> ToolResult:
    if template_name not in _KNOWN_TEMPLATES:
        raise PolicyLoadError(f"sqlmap: unknown template {template_name!r}")
    template = arsenal.template("sqlmap", template_name)
    values = validate_parameters(template, parameters)
    url = _build_test_url(target_url, values["base_path"], values["test_param"])

    binary = template.binary or arsenal.tools["sqlmap"].binary or "sqlmap"
    argv = [
        "--batch", "--level", "1", "--risk", "1", "--technique=BEU",
        "-u", url, "-p", values["test_param"],
    ]
    result = run_subprocess(binary, argv, template.timeout_seconds)
    if not result.timed_out:
        result.stdout = _summarize(result.stdout)
    result.template = template_name
    return result
