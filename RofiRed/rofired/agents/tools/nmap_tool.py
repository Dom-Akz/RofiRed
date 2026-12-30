"""Nmap wrapper. Templates: host_discovery (N0), tcp_connect_scan (N1),
version_detection (N1), default_scripts (N1), vuln_scripts (N2) -- see
policy/arsenal.json. The caller (guardrails/graph.py) decides which
template is allowed to run; this module only renders args and executes.
"""
from __future__ import annotations

from rofired.agents.policy_loader import ArsenalConfig
from rofired.agents.tools.base import ToolResult, render_args, run_subprocess, validate_parameters


def run(arsenal: ArsenalConfig, template_name: str, target_host: str, parameters: dict) -> ToolResult:
    template = arsenal.template("nmap", template_name)
    values = validate_parameters(template, parameters)
    values["target"] = target_host
    argv = render_args(template, values)
    result = run_subprocess(arsenal.tools["nmap"].binary or "nmap", argv, template.timeout_seconds)
    result.template = template_name
    return result
