"""Regression tests for rofired/agents/system_prompt.py -- no file existed
for this module before. Added together with the fix for a reported
production failure: qwen3:4b proposed `ffuf` with
`parameters={"max_seconds": 30}` and no `"template"` key, and was blocked.

Root cause traced to the system prompt itself, not to ffuf_tool.py or
guardrails.py's ffuf wiring: section 11's canonical example showed
`"parameters": {}`, and the old `_arsenal_summary()` rendered `template=`
and `parameters=[...]` as if they were sibling fields rather than showing
`template` as a key *inside* the `parameters` object -- correct once you
already know the rule, easy to miss if you don't. These tests pin down the
fix (every template's line is now a literal, correct `parameters` object
that includes `"template"`) and guard against the same bug recurring --
including a near-miss found while writing the fix: `man_page`/`cve_lookup`
never take a `"template"` key at all (they're evaluated by their own
guardrails.py methods before the generic check runs), so a naive "render
every tool the same way" fix would have taught the model a second wrong
shape for those two.
"""
from __future__ import annotations

import json

import pytest

from rofired.agents.policy_loader import load_all
from rofired.agents.system_prompt import (
    _NO_TEMPLATE_KEY_TOOLS,
    _arsenal_summary,
    _example_parameters_json,
    build_system_prompt,
)
from rofired.agents.tools.base import validate_parameters


@pytest.fixture(scope="module")
def policy():
    return load_all()


def test_every_template_example_includes_the_template_key(policy):
    for tool_name, entry in sorted(policy.arsenal.tools.items()):
        if tool_name in _NO_TEMPLATE_KEY_TOOLS:
            continue
        for tmpl_name, tmpl in sorted(entry.templates.items()):
            example = json.loads(_example_parameters_json(tmpl_name, tmpl.parameters or {}))
            assert example.get("template") == tmpl_name, (
                f"{tool_name}/{tmpl_name}: example {example} is missing/wrong 'template'"
            )


def test_every_template_example_actually_passes_its_own_validation(policy):
    """The regression test that matters most: every example this module
    would show the LLM must itself survive base.validate_parameters for
    that exact template, or the system prompt is teaching the model to
    send something guardrails will reject on arrival -- exactly the gap
    that let the original bug through unnoticed."""
    checked = 0
    for tool_name, entry in sorted(policy.arsenal.tools.items()):
        if tool_name in _NO_TEMPLATE_KEY_TOOLS:
            continue
        for tmpl_name, tmpl in sorted(entry.templates.items()):
            example = json.loads(_example_parameters_json(tmpl_name, tmpl.parameters or {}))
            rest = {k: v for k, v in example.items() if k != "template"}
            validate_parameters(tmpl, rest)  # raises ParameterError on failure
            checked += 1
    assert checked > 0


def test_ffuf_endpoint_discovery_example_is_exactly_template_and_max_seconds(policy):
    tmpl = policy.arsenal.template("ffuf", "endpoint_discovery")
    example = json.loads(_example_parameters_json("endpoint_discovery", tmpl.parameters or {}))
    assert example == {"template": "endpoint_discovery", "max_seconds": 60}


def test_ffuf_subpath_discovery_example_includes_required_base_path(policy):
    tmpl = policy.arsenal.template("ffuf", "subpath_discovery")
    example = json.loads(_example_parameters_json("subpath_discovery", tmpl.parameters or {}))
    assert example["template"] == "subpath_discovery"
    assert "base_path" in example  # required, no default -- must always appear


def test_man_page_and_cve_lookup_are_never_shown_with_a_template_key(policy):
    out = _arsenal_summary(policy)
    assert "{'tool': <one of the tool names above>}" in out
    assert "{'cve_id': ...}" in out
    assert '"template": "read"' not in out
    assert '"template": "lookup"' not in out


def test_arsenal_summary_warns_against_an_empty_parameters_object(policy):
    out = _arsenal_summary(policy)
    assert "NEVER {}" in out


def test_mission_policy_section_11_no_longer_shows_a_bare_empty_parameters_example(policy):
    """The actual root cause: section 11's own worked example used to read
    '"parameters": {}', which is a *valid*-looking but wrong shape to copy
    for any real action. It must now show 'template' is a key inside that
    object, not an empty placeholder."""
    text = policy.mission_policy_text
    assert '"parameters": {},' not in text
    assert '"template"' in text


def test_build_system_prompt_runs_end_to_end(policy):
    prompt = build_system_prompt(policy)
    assert "ffuf" in prompt
    assert "endpoint_discovery" in prompt
    assert '"template": "endpoint_discovery"' in prompt


def test_prompt_explains_finish_and_stop_are_decision_values_not_tools(policy):
    """Regression test: a real mission transcript showed the model
    proposing `{"decision": "run_action", "tool": "finish", ...}` to end a
    completed mission -- there is no tool named "finish", so the
    guardrails correctly blocked it (rule G05, "not in the arsenal
    manifest"), wasting a full step and looking, from the dashboard, like
    something had badly broken ("the llm try to stop the mission but it
    did not go well"). The model only had the bare `decision` enum list
    (run_action/request_approval/finish/stop) to go on -- nothing in the
    prompt ever said 'finish' and 'stop' are values of the top-level
    `decision` field, set directly, never proposed as a tool via
    run_action. The prompt must now say so explicitly, and must say so
    using the literal field/value names the schema actually uses."""
    prompt = build_system_prompt(policy)
    assert "tool named 'finish'" in prompt
    assert "do NOT propose run_action with tool='finish'" in prompt
    assert "propose run_action with tool='stop'" in prompt
    # The guidance must appear before the schema dump, where a model
    # reading top-to-bottom would otherwise hit the bare enum list first
    # with nothing yet explaining what 'finish'/'stop' actually mean.
    assert prompt.index("tool named 'finish'") < prompt.index("single JSON object matching this schema")
