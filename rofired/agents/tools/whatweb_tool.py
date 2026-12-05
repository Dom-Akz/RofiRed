from __future__ import annotations

from rofired.agents.policy_loader import ArsenalConfig
from rofired.agents.tools.base import (
    ToolResult,
    render_args,
    run_subprocess,
    validate_parameters,
)


def run(
    arsenal: ArsenalConfig, template_name: str, target_url: str, parameters: dict
) -> ToolResult:
    template = arsenal.template("whatweb", template_name)
    values = validate_parameters(template, parameters)
    values["url"] = target_url
    argv = render_args(template, values)
    result = run_subprocess(
        arsenal.tools["whatweb"].binary or "whatweb", argv, template.timeout_seconds
    )
    result.template = template_name
    return result
