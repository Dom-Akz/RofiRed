from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass

from rofired.agents.policy_loader import ArsenalTemplate, PolicyLoadError

MAX_CAPTURED_BYTES = 300_000  # per stream, generous for a scan report but bounded


class ParameterError(ValueError):
    pass


@dataclass
class ToolResult:
    tool: str
    template: str
    argv: list[str] | None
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


def _validate_port_list(raw: str) -> str:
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


def validate_parameters(template: ArsenalTemplate, supplied: dict) -> dict[str, str]:
    schema = template.parameters or {}
    unknown = set(supplied) - set(schema)
    if unknown:
        raise ParameterError(
            f"{template.tool}/{template.name}: unknown parameter(s) {sorted(unknown)}"
        )

    out: dict[str, str] = {}
    for name, spec in schema.items():
        value = supplied.get(name, spec.get("default"))
        if value is None:
            raise ParameterError(
                f"{template.tool}/{template.name}: missing parameter {name!r}"
            )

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
        else:
            raise PolicyLoadError(
                f"arsenal.json: {template.tool}/{template.name} parameter "
                f"{name!r} has an unsupported type {ptype!r}"
            )
    return out


def render_args(template: ArsenalTemplate, substitutions: dict[str, str]) -> list[str]:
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
                raise PolicyLoadError(
                    f"arsenal.json: {template.tool}/{template.name} has a "
                    f"malformed/partial placeholder in arg {arg!r}"
                )
            argv.append(arg)
    return argv


def run_subprocess(binary: str, argv: list[str], timeout_seconds: int) -> ToolResult:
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
        stdout, out_trunc = _truncate(
            exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        )
        stderr, err_trunc = _truncate(
            exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        )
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
