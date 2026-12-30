"""ffuf wrapper: HTTP content/endpoint-discovery fuzzing (MissionPolicy.md
6.6). Added to stop the LLM mapping VAmPI's surface by calling http_client
once per guessed path (slow, unbounded, no reason to ever converge) --
one bounded ffuf run tries a fixed wordlist and reports which paths
actually exist, which http_client is then used to inspect.

Read-only and GET-only *by construction*, same exception category as
nmap/whatweb/nikto (arsenal.json's _README): no template below declares a
method or body parameter, so there is no input that could turn this into
a state-changing request -- the only two things the LLM ever supplies are
which template to run and, for subpath_discovery, one already-validated
safe path prefix (base.py's "url_segment" parameter type: one or more
'/'-separated segments of letters/digits/_/- only, no '.' anywhere and no
empty segment, so it can never contain '..', start or end with '/', or
smuggle a scheme/host -- only a deeper prefix under the same fuzzed
target). Three things are deliberately *never* LLM parameters, mirroring how
nmap_tool.py/whatweb_tool.py inject the scope-resolved target themselves
rather than accept it as a parameter:

  - the wordlist (always config.FFUF_WORDLIST_PATH -- a fixed, policy file)
  - the output file (a fresh, single-use temp path per run)
  - the URL's host/port (the scope-resolved target_url the caller passes in,
    exactly like whatweb_tool.py/nikto_tool.py already require)

ffuf's own JSON report (-of json -o <tmp file>) is read back and reduced to
a compact path/status/length summary -- that summary (not ffuf's raw
terminal output) becomes ToolResult.stdout, so every downstream step
(truncation, the prompt-injection scanner, conversation feedback) treats
it exactly like any other tool's output, and the temp file never outlives
this one call.
"""
from __future__ import annotations

import json
import os
import tempfile

from rofired.agents import config
from rofired.agents.policy_loader import ArsenalConfig, PolicyLoadError
from rofired.agents.tools.base import (
    ParameterError,
    ToolResult,
    render_args,
    run_subprocess,
    validate_parameters,
)

#: Generous for VAmPI's small, hand-curated wordlist (policy/wordlists/
#: api_endpoints.txt); still bounded so a noisy run can't flood the LLM's
#: own context window with thousands of matched lines.
MAX_RESULTS_IN_SUMMARY = 200

_KNOWN_TEMPLATES = {"endpoint_discovery", "subpath_discovery"}


def _build_fuzz_url(template_name: str, target_url: str, base_path: str | None) -> str:
    """Appends the literal FUZZ keyword ffuf substitutes wordlist lines
    into. `target_url` is the already scope-resolved base URL (built the
    same way whatweb/nikto's is, via graph.py's _resolved_http_url) --
    this function only ever appends to it, never parses or replaces its
    host/port, so there is no way for a path segment to redirect ffuf
    off-target."""
    if template_name not in _KNOWN_TEMPLATES:
        raise PolicyLoadError(f"ffuf: unknown template {template_name!r}")
    root = target_url.rstrip("/")
    if template_name == "subpath_discovery":
        if not base_path:
            raise ParameterError("ffuf/subpath_discovery requires 'base_path'")
        return f"{root}/{base_path}/FUZZ"
    return f"{root}/FUZZ"


def _summarize(output_path: str) -> str:
    """Reduces ffuf's -of json report to a short, stable text summary.
    Never raises: a missing/unreadable/malformed report is itself an
    observation worth returning as output (e.g. ffuf exited before writing
    one), not a crash that would take down the whole mission -- same
    fail-soft posture as analysis.parse_nmap_xml for malformed nmap XML.
    """
    try:
        with open(output_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        return f"(ffuf produced no readable JSON report: {exc})"

    results = data.get("results") or []
    tried = None
    try:
        tried = data.get("config", {}).get("inputproviders", [{}])[0].get("count")
    except (AttributeError, IndexError, TypeError):
        pass

    lines = [
        f"ffuf: {len(results)} matching path(s)"
        + (f" out of {tried} tried" if tried is not None else "")
    ]
    for r in results[:MAX_RESULTS_IN_SUMMARY]:
        path = r.get("input", {}).get("FUZZ", r.get("url", "?"))
        lines.append(f"  {r.get('status', '?'):>3}  {r.get('length', '?'):>7} bytes  /{path}")
    remaining = len(results) - MAX_RESULTS_IN_SUMMARY
    if remaining > 0:
        lines.append(f"  ...and {remaining} more (truncated)")
    return "\n".join(lines)


def run(arsenal: ArsenalConfig, template_name: str, target_url: str, parameters: dict):
    """Returns a base.ToolResult, same shape as every subprocess tool here.

    `parameters` is whatever the caller validated already (graph.py passes
    guardrails' GuardrailResult.validated_parameters, exactly like
    nmap_tool.py/whatweb_tool.py/nikto_tool.py); this function re-validates
    independently so it is safe to call directly too, same convention as
    every other tool wrapper in this package.
    """
    template = arsenal.template("ffuf", template_name)
    values = validate_parameters(template, parameters)
    fuzz_url = _build_fuzz_url(template_name, target_url, values.pop("base_path", None))
    values["url"] = fuzz_url

    if not config.FFUF_WORDLIST_PATH.is_file():
        raise PolicyLoadError(
            f"ffuf: wordlist not found at {config.FFUF_WORDLIST_PATH} -- this is a fixed "
            "policy file (config.FFUF_WORDLIST_PATH / ROFIRED_FFUF_WORDLIST), not something "
            "a mission can supply or repair on its own"
        )
    values["wordlist_path"] = str(config.FFUF_WORDLIST_PATH)

    fd, output_path = tempfile.mkstemp(prefix="rofired_ffuf_", suffix=".json")
    os.close(fd)
    values["output_file"] = output_path
    try:
        argv = render_args(template, values)
        result = run_subprocess(arsenal.tools["ffuf"].binary or "ffuf", argv, template.timeout_seconds)
        if not result.timed_out:
            result.stdout = _summarize(output_path)
        result.template = template_name
        return result
    finally:
        try:
            os.remove(output_path)
        except OSError:
            pass
