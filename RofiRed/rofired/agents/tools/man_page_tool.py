"""Read-only local documentation lookup (MissionPolicy.md 6.4). Level N0,
never touches a target. Tries `man`, falls back to `<binary> --help`.

Documentation text returned here is untrusted data like any other tool
output (section 7): it helps the LLM pick an allowed option, it never
grants permission to use an option that isn't in the tool's arsenal
template.
"""
from __future__ import annotations

import subprocess

from rofired.agents.policy_loader import ArsenalConfig, PolicyLoadError
from rofired.agents.tools.base import MAX_CAPTURED_BYTES, ToolResult


def run(arsenal: ArsenalConfig, tool_name: str) -> ToolResult:
    if tool_name not in arsenal.tools:
        raise PolicyLoadError(f"{tool_name!r} is not in the arsenal manifest")
    binary = arsenal.tools[tool_name].binary
    if not binary:
        return ToolResult(
            tool="man_page",
            template="read",
            argv=None,
            returncode=0,
            stdout=f"{tool_name} has no standalone binary (it is run in-process); no man page applies.",
            stderr="",
            timed_out=False,
            duration_seconds=0.0,
        )

    for argv in (["man", binary], [binary, "--help"], [binary, "-h"]):
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=15, shell=False)
            if proc.returncode == 0 and proc.stdout.strip():
                return ToolResult(
                    tool="man_page",
                    template="read",
                    argv=argv,
                    returncode=proc.returncode,
                    stdout=proc.stdout[:MAX_CAPTURED_BYTES],
                    stderr=proc.stderr[:MAX_CAPTURED_BYTES],
                    timed_out=False,
                    duration_seconds=0.0,
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue

    return ToolResult(
        tool="man_page",
        template="read",
        argv=None,
        returncode=1,
        stdout="",
        stderr=f"no man page or --help output available for {binary!r}",
        timed_out=False,
        duration_seconds=0.0,
    )
