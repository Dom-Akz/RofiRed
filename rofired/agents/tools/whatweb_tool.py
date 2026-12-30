"""WhatWeb wrapper. Templates: fingerprint (N0), fingerprint_aggressive (N1).

`target_url` must already have been built from the scope-resolved host and
port (see guardrails.py / http_client_tool.build_url) -- this module does
not accept an arbitrary URL from the LLM.
"""
from __future__ import annotations

from rofired.agents.policy_loader import ArsenalConfig
from rofired.agents.tools.base import ToolResult, render_args, run_subprocess, validate_parameters


def run(arsenal: ArsenalConfig, template_name: str, target_url: str, parameters: dict) -> ToolResult:
    template = arsenal.template("whatweb", template_name)
    values = validate_parameters(template, parameters)
    values["url"] = target_url
    argv = render_args(template, values)
    result = run_subprocess(arsenal.tools["whatweb"].binary or "whatweb", argv, template.timeout_seconds)
    result.template = template_name
    return result
