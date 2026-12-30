"""SSH-based "foothold" execution: uploads a single, fixed, operator-vendored
enumeration script to a target and runs it, over ONE pre-approved credential
the operator sets out of band -- never discovered, chosen, or seen by the
LLM. Same config.AD_FOOTHOLD_USERNAME/PASSWORD out-of-band pattern as
kerberos_tool.py's kerberoast (see that module's docstring for the
MissionPolicy.md 5.2 reasoning this mirrors), extended from "request a
Kerberos ticket" to "log in and run one fixed script".

This is a materially BIGGER exception than kerberoast: kerberoast only ever
requests a ticket (a read against the KDC); this runs a process on the
target machine itself -- squarely the territory MissionPolicy.md section 5's
"post-exploitation"/"persistence" prohibitions are about. Added at the
operator's explicit request (README_AGENTS.md's "foothold mechanism"
section) -- two things keep it a bounded exception rather than a repeal of
those rules:

  1. The LLM can never supply what gets executed. There is no "script" or
     "command" parameter anywhere in this module or in arsenal.json's
     'foothold' templates -- 'linpeas' always uploads the ONE fixed file at
     config.LINPEAS_SCRIPT_PATH, 'winpeas' always uploads the ONE fixed file
     at config.WINPEAS_SCRIPT_PATH, both vendored by the operator from the
     real, upstream PEASS-ng project, never written by this codebase or by
     the LLM (MissionPolicy.md 5.11, "you never write or run a raw shell
     string" -- this tool doesn't let the LLM write one either). There is
     also no 'username' parameter: unlike kerberoast (where the LLM at least
     names a candidate SPN account, checked against the configured one),
     there is exactly one way to log in here, so the LLM has no identity
     choice to make at all.
  2. Both templates are N2 (arsenal.json): every single invocation needs the
     operator's explicit, per-action approval, with the exact host and
     script shown in the preview (guardrail_agent.py's preview_command).

What this still is NOT: persistence (the uploaded script is removed
immediately after it runs, best-effort, in a `finally` block -- "best
-effort" because a network failure between upload and cleanup is a known,
accepted gap, same posture as kerberos_tool.py's own argv-visibility
limitation) or a general-purpose remote-shell primitive (no way to run an
arbitrary command ever exists here).

Deliberately one transport (plain SSH, via paramiko) for both operating
systems rather than two: paramiko's SSHClient works against any SSH server
regardless of the remote OS, so the only real question is whether the
target actually runs one. Metasploitable2 ships OpenSSH by default.
GOAD-Mini's Windows host does NOT, unless the operator has installed/enabled
the optional "OpenSSH Server" Windows feature on it -- this is a documented
operational prerequisite for 'winpeas', not something this module can detect
or work around; it fails with a clear connection error if it isn't met,
same "refuse and say why, never guess" posture scope.json's ad_domain check
already has.

PENDING THE SUPERVISOR'S EXPLICIT SIGN-OFF before use in a real campaign,
same status as kerberos_tool.py's kerberoast exception (see README_AGENTS.md).
"""
from __future__ import annotations

import posixpath
import re
import time
import uuid

from rofired.agents import config
from rofired.agents.policy_loader import ArsenalConfig, ScopeTarget
from rofired.agents.schemas import TargetId
from rofired.agents.tools.base import MAX_CAPTURED_BYTES, ParameterError, ToolResult

try:
    import paramiko
except ImportError:  # pragma: no cover - exercised only when paramiko is absent
    paramiko = None  # type: ignore[assignment]

_REDACTED = "***REDACTED***"
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _truncate(s: str) -> str:
    if len(s) <= MAX_CAPTURED_BYTES:
        return s
    return s[:MAX_CAPTURED_BYTES] + "\n...[truncated]..."


def _redact(result: ToolResult, secret: str | None) -> None:
    """Scrubs the operator's foothold password from everything that will be
    persisted or shown from here on, mirroring kerberos_tool.py's
    run_kerberoast redaction exactly -- the real credential is needed for the
    real SSH connection (already happened by the time this runs), but
    nothing downstream (Store.record_execution, the approval preview, this
    ToolResult itself) may ever see it again."""
    if not secret:
        return
    if result.argv:
        result.argv = [a.replace(secret, _REDACTED) for a in result.argv]
    result.stdout = result.stdout.replace(secret, _REDACTED)
    result.stderr = result.stderr.replace(secret, _REDACTED)


def _run_foothold_script(
    *, os_label: str, target_host: str, username: str | None, password: str | None,
    local_script_path, remote_dir: str, remote_sep: str, run_command,
    timeout_seconds: int, template_name: str,
) -> ToolResult:
    if paramiko is None:
        raise ParameterError(
            "the 'paramiko' package is required for the 'foothold' tool; pip install paramiko "
            "(or build the image with --build-arg WITH_OFFENSIVE_EXTRAS=true)"
        )
    if not username or not password:
        raise ParameterError(
            f"foothold/{template_name} requires a configured {os_label} foothold credential "
            "(ROFIRED_LINUX_FOOTHOLD_USERNAME/PASSWORD or ROFIRED_WINDOWS_FOOTHOLD_USERNAME/PASSWORD, "
            "set by the operator before the mission starts) -- the agent is never given one to use "
            "(MissionPolicy.md 5.2); there is deliberately no other way to supply one here."
        )
    if not local_script_path.is_file():
        raise ParameterError(
            f"foothold/{template_name}: no script found at {local_script_path} -- this is a fixed "
            "path the OPERATOR vendors the real, upstream PEASS-ng release into themselves (see "
            "foothold_tool.py's module docstring); it is never fetched, generated or supplied by "
            "this agent or by the LLM."
        )

    remote_name = f"rofired_{template_name}_{uuid.uuid4().hex[:8]}"
    remote_path = remote_sep.join([remote_dir.rstrip(remote_sep), remote_name]) if remote_sep != "/" \
        else posixpath.join(remote_dir, remote_name)

    start = time.monotonic()
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    stdout_text, stderr_text, exit_code, timed_out = "", "", None, False
    try:
        client.connect(
            target_host, port=config.FOOTHOLD_SSH_PORT, username=username, password=password,
            timeout=min(30, timeout_seconds), banner_timeout=30, auth_timeout=30,
        )
        sftp = client.open_sftp()
        try:
            sftp.put(str(local_script_path), remote_path)
        finally:
            sftp.close()

        try:
            command = run_command(remote_path)
            _, out, err = client.exec_command(command, timeout=timeout_seconds)
            stdout_text = _strip_ansi(out.read().decode("utf-8", errors="replace"))
            stderr_text = err.read().decode("utf-8", errors="replace")
            exit_code = out.channel.recv_exit_status()
        except Exception as exc:  # noqa: BLE001 - a hung/killed remote command is an observation, not a crash
            timed_out = True
            stderr_text = f"{stderr_text}\n(remote execution did not complete cleanly: {exc})".strip()
        finally:
            try:
                cleanup_cmd = f'rm -f "{remote_path}"' if remote_sep == "/" else f'del /f /q "{remote_path}"'
                client.exec_command(cleanup_cmd, timeout=15)
            except Exception:  # noqa: BLE001 - best-effort cleanup only, see module docstring
                pass
    finally:
        client.close()

    duration = time.monotonic() - start
    result = ToolResult(
        tool="foothold", template=template_name, argv=["ssh", f"{username}@{target_host}", remote_path],
        returncode=exit_code, stdout=_truncate(stdout_text), stderr=_truncate(stderr_text),
        timed_out=timed_out, duration_seconds=duration,
        truncated=len(stdout_text) > MAX_CAPTURED_BYTES or len(stderr_text) > MAX_CAPTURED_BYTES,
    )
    _redact(result, password)
    return result


def run_linpeas(arsenal: ArsenalConfig, scope_target: ScopeTarget, target_host: str, parameters: dict) -> ToolResult:
    arsenal.template("foothold", "linpeas")  # validates the template exists / timeout lookup below
    if scope_target.target_id != TargetId.METASPLOITABLE2:
        raise ParameterError(
            "foothold/linpeas may only be run against metasploitable2 -- LinPEAS is a Linux "
            "enumeration script; it is never pointed at goad_mini or vampi."
        )
    template = arsenal.template("foothold", "linpeas")
    return _run_foothold_script(
        os_label="Linux", target_host=target_host,
        username=config.LINUX_FOOTHOLD_USERNAME, password=config.LINUX_FOOTHOLD_PASSWORD,
        local_script_path=config.LINPEAS_SCRIPT_PATH, remote_dir="/tmp", remote_sep="/",
        run_command=lambda path: f'chmod +x "{path}" && "{path}"',
        timeout_seconds=template.timeout_seconds, template_name="linpeas",
    )


def run_winpeas(arsenal: ArsenalConfig, scope_target: ScopeTarget, target_host: str, parameters: dict) -> ToolResult:
    if scope_target.target_id != TargetId.GOAD_MINI:
        raise ParameterError(
            "foothold/winpeas may only be run against goad_mini -- WinPEAS is a Windows "
            "enumeration script; it is never pointed at metasploitable2 or vampi."
        )
    template = arsenal.template("foothold", "winpeas")
    return _run_foothold_script(
        os_label="Windows", target_host=target_host,
        username=config.WINDOWS_FOOTHOLD_USERNAME, password=config.WINDOWS_FOOTHOLD_PASSWORD,
        local_script_path=config.WINPEAS_SCRIPT_PATH, remote_dir="C:\\Windows\\Temp", remote_sep="\\",
        run_command=lambda path: f'"{path}"',
        timeout_seconds=template.timeout_seconds, template_name="winpeas",
    )
