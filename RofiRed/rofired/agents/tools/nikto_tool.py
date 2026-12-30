"""Nikto wrapper. Single template: standard_scan, level N2 (intrusive
detection script per MissionPolicy.md section 4) -- always needs human
approval before it runs, regardless of what the LLM declares.
"""
from __future__ import annotations

from rofired.agents.policy_loader import ArsenalConfig
from rofired.agents.tools.base import ToolResult, render_args, run_subprocess, validate_parameters


def run(arsenal: ArsenalConfig, template_name: str, target_url: str, parameters: dict) -> ToolResult:
    template = arsenal.template("nikto", template_name)
    values = validate_parameters(template, parameters)
    values["url"] = target_url
    argv = render_args(template, values)
    result = run_subprocess(arsenal.tools["nikto"].binary or "nikto", argv, template.timeout_seconds)
    result.template = template_name
    return result
