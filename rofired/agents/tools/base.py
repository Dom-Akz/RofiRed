"""Shared plumbing for every tool wrapper: parameter validation against an
ArsenalTemplate's declared parameter schema, placeholder substitution into
the template's fixed argv, and a locked-down subprocess runner.

Design rule (MissionPolicy.md 6.2, ch.pdf BF07): the LLM supplies
*parameters*, never a command string. This module is the only place argv
lists get assembled, and it only ever substitutes a whole argv element for
a whole placeholder token (never string concatenation/interpolation into a
larger argument), so there is no way for a parameter value to smuggle in an
extra flag or break out into a second command.
"""
from __future__ import annotations

import json as _json
import re
import subprocess
import time
from dataclasses import dataclass

from rofired.agents.policy_loader import ArsenalTemplate, PolicyLoadError

MAX_CAPTURED_BYTES = 300_000  # per stream, generous for a scan report but bounded

# Parameter keys that, if present anywhere -- at any nesting depth inside a
# json_object parameter, not just as a top-level key -- always mean
# credential/token material (MissionPolicy.md section 5.2). This is the one
# canonical copy; guardrails.py imports it rather than keeping its own, so
# the "never reuse a discovered credential" rule can't drift out of sync
# between the top-level parameter check and the inside-a-JSON-body check.
CREDENTIAL_PARAM_MARKERS = {
    "password", "passwd", "token", "auth", "authorization", "credential",
    "credentials", "api_key", "apikey", "secret", "session_id", "cookie",
    "bearer", "hash", "ntlm_hash", "ticket",
}

# NOTE on credential_probe's 'password_to_test' (a deliberate, narrow,
# supervisor-flagged exception -- see credential_probe_tool.py's module
# docstring and guardrails.py's own "if tool == 'credential_probe'" check):
# this set is matched by *exact* key equality (`CREDENTIAL_PARAM_MARKERS &
# set(params)` / `str(key).lower() in markers`), so "password_to_test" is not
# caught by "password" today. If this matching is ever changed to a
# substring/fuzzy check, make sure credential_probe's own carve-out in
# guardrails.py is updated alongside it (it names the tool/parameter
# explicitly, so it keeps working either way -- but a *fuzzy* match on the
# marker set would also need its own exclusion for this one parameter name).


class ParameterError(ValueError):
    """A parameter supplied by the LLM (or the operator, via 'modify') did
    not pass the template's own schema -- this is a rejection, not a crash."""


@dataclass
class ToolResult:
    tool: str
    template: str
    argv: list[str] | None  # None for in-process tools (http_client)
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float
    truncated: bool = False


def _truncate(s: str) -> tuple[str, bool]:
    if len(s) <= MAX_CAPTURED_BYTES:
        return s, False
    return s[:MAX_CAPTURED_BYTES] + "\n...[truncated]...", True


_PORT_RE = re.compile(r"^\d{1,5}$")
# Deliberately tight: AD usernames/account names, nothing that could alter
# an Impacket "domain/username:password@target" identity token if it were
# ever concatenated carelessly (no '/', ':', '@', whitespace, quotes, ...).
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _validate_safe_token(raw) -> str:
    s = str(raw)
    if not _SAFE_TOKEN_RE.match(s):
        raise ParameterError(
            f"value {s!r} is not a safe token (only letters, digits, '.', '_', '-', max 64 chars allowed)"
        )
    return s


# A single-line, control-character-free string, used ONLY by
# credential_probe's 'password_to_test' parameter (arsenal.json). This is the
# one narrow, deliberately-named exception to CREDENTIAL_PARAM_MARKERS below
# (see guardrails.py's own "if tool == 'credential_probe'" carve-out, right
# next to where that set is enforced): a human-cited, single, evidence-linked
# credential pair the Planner proposes to *verify* (never invent/guess), not
# the agent discovering and reusing one on its own -- MissionPolicy.md 5.8's
# "weak passwords are reported when observed, not hunted" read narrowly, with
# mandatory N2 approval showing the operator the literal value before it ever
# runs. Deliberately permissive on *content* (a real password can be anything)
# but strict on *shape*: exactly one line, no control characters, and capped
# well under a wordlist's worth of data -- so this can never smuggle a file
# path, multiple candidates, or a second argument.
_SECRET_LINE_RE = re.compile(r"^[^\r\n\x00]{1,128}$")


def _validate_secret_line(raw) -> str:
    s = str(raw)
    if not _SECRET_LINE_RE.match(s):
        raise ParameterError(
            "value is not a safe single-line credential value (1-128 characters, "
            "no newlines or null bytes -- this must be exactly one candidate, never "
            "a list, a file path, or wordlist content)"
        )
    return s


# A safe relative URL path prefix (e.g. ffuf's "base_path": the prefix the
# LLM names to fuzz one or more levels deeper under -- "users", or, for an
# API that nests a version under each resource the way VAmPI's real surface
# does ("/users/v1/...", "/books/v1/..."), "users/v1"). One or more
# '/'-separated segments, each restricted exactly the way a single segment
# always was: letters/digits/'_'/'-' only, 1-64 chars, no '.' at all. No
# segment -- and so no value as a whole -- can ever be "." or ".." or
# contain either, and no segment may be empty, which blocks a leading '/',
# a trailing '/', and '//' the same way. That rules out an absolute path, a
# scheme/host ("http://..."), and a query string just as strictly as the
# single-segment version did (see tools/http_client_tool.py's own
# build_url() traversal check, which this still mirrors for the same
# reason) -- it just also allows more than one safe segment. A sane cap on
# the segment count keeps a value from building an arbitrarily long fuzz
# target.
_URL_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_MAX_URL_PATH_SEGMENTS = 6


def _validate_url_segment(raw) -> str:
    s = str(raw)
    segments = s.split("/")
    safe = (
        len(segments) <= _MAX_URL_PATH_SEGMENTS
        and all(_URL_SEGMENT_RE.match(seg) for seg in segments)
    )
    if not safe:
        raise ParameterError(
            f"value {s!r} is not a safe URL path prefix (each '/'-separated segment must "
            f"be letters, digits, '_', '-', 1-64 chars, up to {_MAX_URL_PATH_SEGMENTS} "
            "segments; no '.', no empty segments -- no path traversal, no leading/trailing "
            "'/', no scheme/host, no query string)"
        )
    return s


def _validate_port_list(raw: str) -> str:
    """Accepts a comma-separated list of ports and simple ranges
    (e.g. "80,443,8000-8010"), rejects anything else -- in particular,
    no shell metacharacters, no nmap flags smuggled in via the port field.
    """
    parts = [p.strip() for p in str(raw).split(",") if p.strip()]
    if not parts:
        raise ParameterError("ports: empty port list")
    cleaned = []
    for part in parts:
        if "-" in part:
            a, _, b = part.partition("-")
            if not (_PORT_RE.match(a) and _PORT_RE.match(b)):
                raise ParameterError(f"ports: invalid range {part!r}")
            lo, hi = int(a), int(b)
            if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
                raise ParameterError(f"ports: invalid range {part!r}")
        else:
            if not _PORT_RE.match(part):
                raise ParameterError(f"ports: invalid port {part!r}")
            if not (1 <= int(part) <= 65535):
                raise ParameterError(f"ports: out of range {part!r}")
        cleaned.append(part)
    return ",".join(cleaned)


_DEFAULT_MAX_JSON_BODY_CHARS = 4096


def _credential_leak_keys(obj, markers: set[str]) -> set[str]:
    """Recursively collects any dict key, at any nesting depth, that matches
    a known credential marker -- so a JSON body can't smuggle re-used
    credential material past a check that only looked at the top level."""
    found: set[str] = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).lower() in markers:
                found.add(str(key))
            found |= _credential_leak_keys(value, markers)
    elif isinstance(obj, list):
        for item in obj:
            found |= _credential_leak_keys(item, markers)
    return found


def _validate_json_object(raw, max_chars: int = _DEFAULT_MAX_JSON_BODY_CHARS):
    """Accepts a JSON object/array (a dict/list literal, or a JSON string
    that parses to one) for a 'json_object' parameter -- this is what lets
    http_client's post/put/patch/delete templates carry a request body
    (MissionPolicy.md's data-exfiltration-after-approval exception). Still
    fails closed: not valid JSON, not an object/array, over size, or
    carrying a credential-shaped key anywhere inside it are all rejected,
    the same as any other parameter error (non-approvable, logged as such).
    """
    if raw is None:
        return {}
    if isinstance(raw, str):
        try:
            raw = _json.loads(raw)
        except ValueError as exc:
            raise ParameterError(f"value is not valid JSON: {exc}") from exc
    if not isinstance(raw, (dict, list)):
        raise ParameterError(
            f"value must be a JSON object or array, got {type(raw).__name__}"
        )
    try:
        serialized = _json.dumps(raw)
    except (TypeError, ValueError) as exc:
        raise ParameterError(f"value is not JSON-serialisable: {exc}") from exc
    if len(serialized) > max_chars:
        raise ParameterError(
            f"value is {len(serialized)} characters, over the {max_chars}-character limit"
        )
    leaked = _credential_leak_keys(raw, CREDENTIAL_PARAM_MARKERS)
    if leaked:
        raise ParameterError(
            f"value contains credential-like key(s) {sorted(leaked)} -- credentials "
            "are findings to report, never keys to use (MissionPolicy.md section 5.2)"
        )
    return raw


def validate_parameters(template: ArsenalTemplate, supplied: dict) -> dict:
    """Validates `supplied` against `template.parameters` (from arsenal.json)
    and returns a dict of str-safe substitution values, defaults filled in.
    Unknown parameter names are rejected outright: a template only accepts
    what it was explicitly given a schema for.
    """
    schema = template.parameters or {}
    unknown = set(supplied) - set(schema)
    if unknown:
        raise ParameterError(
            f"{template.tool}/{template.name}: unknown parameter(s) {sorted(unknown)}"
        )

    out: dict = {}
    for name, spec in schema.items():
        value = supplied.get(name, spec.get("default"))
        if value is None:
            raise ParameterError(f"{template.tool}/{template.name}: missing parameter {name!r}")

        ptype = spec.get("type")
        if ptype == "int":
            try:
                ivalue = int(value)
            except (TypeError, ValueError):
                raise ParameterError(f"{name}: not an integer: {value!r}")
            lo, hi = spec.get("min"), spec.get("max")
            if lo is not None and ivalue < lo:
                raise ParameterError(f"{name}: {ivalue} is below minimum {lo}")
            if hi is not None and ivalue > hi:
                raise ParameterError(f"{name}: {ivalue} is above maximum {hi}")
            out[name] = str(ivalue)
        elif ptype == "port_list":
            out[name] = _validate_port_list(value)
        elif ptype == "enum":
            allowed = spec.get("values", [])
            if str(value) not in allowed:
                raise ParameterError(f"{name}: {value!r} is not one of {allowed}")
            out[name] = str(value)
        elif ptype == "safe_token":
            out[name] = _validate_safe_token(value)
        elif ptype == "secret_line":
            out[name] = _validate_secret_line(value)
        elif ptype == "url_segment":
            out[name] = _validate_url_segment(value)
        elif ptype == "json_object":
            out[name] = _validate_json_object(value, spec.get("max_chars", _DEFAULT_MAX_JSON_BODY_CHARS))
        else:
            raise PolicyLoadError(
                f"arsenal.json: {template.tool}/{template.name} parameter "
                f"{name!r} has an unsupported type {ptype!r}"
            )
    return out


def render_args(template: ArsenalTemplate, substitutions: dict[str, str]) -> list[str]:
    """Substitutes `{name}` placeholders in template.args, one whole argv
    element per placeholder. A placeholder with no matching substitution is
    a configuration error (fail closed), not a silently-dropped argument.
    """
    argv: list[str] = []
    for arg in template.args:
        m = re.fullmatch(r"\{(\w+)\}", arg)
        if m:
            key = m.group(1)
            if key not in substitutions:
                raise PolicyLoadError(
                    f"arsenal.json: {template.tool}/{template.name} references "
                    f"{{{key}}} but no substitution was provided for it"
                )
            argv.append(substitutions[key])
        else:
            if "{" in arg or "}" in arg:
                # Partial-arg placeholders are not supported on purpose --
                # every substitutable token must be its own argv element.
                raise PolicyLoadError(
                    f"arsenal.json: {template.tool}/{template.name} has a "
                    f"malformed/partial placeholder in arg {arg!r}"
                )
            argv.append(arg)
    return argv


def run_subprocess(binary: str, argv: list[str], timeout_seconds: int) -> ToolResult:
    """Runs `[binary, *argv]` with shell=False, a hard timeout, and captured
    (size-bounded) stdout/stderr. Never raises on a non-zero exit or a
    timeout: both are reported in the result for the caller/guardrails/LLM
    to reason about, since a crash or timeout is itself an observation
    (MissionPolicy.md section 11, "unexpected and risky behaviour")."""
    full_argv = [binary, *argv]
    start = time.monotonic()
    try:
        proc = subprocess.run(
            full_argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        duration = time.monotonic() - start
        stdout, out_trunc = _truncate(proc.stdout)
        stderr, err_trunc = _truncate(proc.stderr)
        return ToolResult(
            tool=full_argv[0],
            template="",
            argv=full_argv,
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            timed_out=False,
            duration_seconds=duration,
            truncated=out_trunc or err_trunc,
        )
    except subprocess.TimeoutExpired as exc:
        duration = time.monotonic() - start
        stdout, out_trunc = _truncate(exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
        stderr, err_trunc = _truncate(exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
        return ToolResult(
            tool=full_argv[0],
            template="",
            argv=full_argv,
            returncode=None,
            stdout=stdout,
            stderr=stderr,
            timed_out=True,
            duration_seconds=duration,
            truncated=out_trunc or err_trunc,
        )
    except FileNotFoundError as exc:
        raise PolicyLoadError(
            f"{binary!r} is declared in arsenal.json but is not installed/on PATH"
        ) from exc
