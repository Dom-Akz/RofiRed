"""Unit tests for rofired/agents/tools/ffuf_tool.py -- no real ffuf binary
needed (run_subprocess is monkeypatched), same approach as
test_kerberos_tool.py. Focus: the three things that are never allowed to be
an LLM parameter (wordlist, output file, HTTP host/port) really do come from
the wrapper and not from `parameters`, the base_path traversal guarantee,
and that ffuf's JSON report -- not raw ffuf terminal output -- is what ends
up in ToolResult.stdout.
"""
from __future__ import annotations

import json

import pytest

from rofired.agents import config
from rofired.agents.policy_loader import PolicyLoadError, load_all
from rofired.agents.tools import ffuf_tool
from rofired.agents.tools.base import ParameterError, ToolResult


@pytest.fixture(scope="module")
def policy():
    return load_all()


def _stub_result(argv, returncode=0, stdout="", stderr="", timed_out=False):
    return ToolResult(
        tool="ffuf", template="", argv=argv, returncode=returncode,
        stdout=stdout, stderr=stderr, timed_out=timed_out, duration_seconds=0.01,
    )


def _fake_run_subprocess_writing(report: dict):
    """Returns a fake run_subprocess that writes `report` to whatever path
    follows '-o' in argv -- i.e. the real, freshly-generated temp path
    ffuf_tool.run() built, exactly like the real ffuf binary would."""

    def fake(binary, argv, timeout_seconds):
        out_path = argv[argv.index("-o") + 1]
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(report, f)
        return _stub_result(argv)

    return fake


def test_endpoint_discovery_builds_expected_argv_and_injects_fixed_parts(monkeypatch, policy):
    captured = {}

    def fake_run_subprocess(binary, argv, timeout_seconds):
        captured["binary"] = binary
        captured["argv"] = argv
        out_path = argv[argv.index("-o") + 1]
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"results": []}, f)
        return _stub_result(argv)

    monkeypatch.setattr(ffuf_tool, "run_subprocess", fake_run_subprocess)

    result = ffuf_tool.run(policy.arsenal, "endpoint_discovery", "http://10.77.0.10:5000", {})

    assert captured["binary"] == "ffuf"
    argv = captured["argv"]
    assert argv[argv.index("-u") + 1] == "http://10.77.0.10:5000/FUZZ"
    # The wordlist is always the fixed policy file -- never something the
    # caller's `parameters` dict could have supplied or overridden.
    assert argv[argv.index("-w") + 1] == str(config.FFUF_WORDLIST_PATH)
    # GET-only by construction: no -X anywhere in the fixed args.
    assert "-X" not in argv
    assert result.template == "endpoint_discovery"


def test_subpath_discovery_appends_the_validated_base_path(monkeypatch, policy):
    captured = {}

    def fake_run_subprocess(binary, argv, timeout_seconds):
        captured["argv"] = argv
        out_path = argv[argv.index("-o") + 1]
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"results": []}, f)
        return _stub_result(argv)

    monkeypatch.setattr(ffuf_tool, "run_subprocess", fake_run_subprocess)

    ffuf_tool.run(
        policy.arsenal, "subpath_discovery", "http://10.77.0.10:5000", {"base_path": "users"},
    )

    argv = captured["argv"]
    assert argv[argv.index("-u") + 1] == "http://10.77.0.10:5000/users/FUZZ"


def test_subpath_discovery_appends_a_safe_multi_segment_base_path(monkeypatch, policy):
    """VAmPI nests a version under each resource ("/users/v1/...",
    "/books/v1/..."), so a multi-segment prefix like "users/v1" must be
    accepted and appended whole, not rejected as "not a single safe URL
    path segment" (the bug this test guards against regressing)."""
    captured = {}

    def fake_run_subprocess(binary, argv, timeout_seconds):
        captured["argv"] = argv
        out_path = argv[argv.index("-o") + 1]
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"results": []}, f)
        return _stub_result(argv)

    monkeypatch.setattr(ffuf_tool, "run_subprocess", fake_run_subprocess)

    ffuf_tool.run(
        policy.arsenal, "subpath_discovery", "http://10.77.0.10:5000", {"base_path": "users/v1"},
    )

    argv = captured["argv"]
    assert argv[argv.index("-u") + 1] == "http://10.77.0.10:5000/users/v1/FUZZ"


def test_subpath_discovery_rejects_an_unsafe_base_path(monkeypatch, policy):
    monkeypatch.setattr(ffuf_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError):
        ffuf_tool.run(
            policy.arsenal, "subpath_discovery", "http://10.77.0.10:5000",
            {"base_path": "../../etc"},
        )


def test_subpath_discovery_requires_base_path(monkeypatch, policy):
    monkeypatch.setattr(ffuf_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError):
        ffuf_tool.run(policy.arsenal, "subpath_discovery", "http://10.77.0.10:5000", {})


def test_unknown_template_is_rejected(monkeypatch, policy):
    monkeypatch.setattr(ffuf_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(PolicyLoadError):
        ffuf_tool.run(policy.arsenal, "brute_force_everything", "http://10.77.0.10:5000", {})


def test_output_is_the_json_summary_not_raw_ffuf_terminal_output(monkeypatch, policy):
    fake = _fake_run_subprocess_writing({
        "results": [
            {"input": {"FUZZ": "users"}, "status": 200, "length": 42},
            {"input": {"FUZZ": "books/v1"}, "status": 401, "length": 0},
        ],
    })
    monkeypatch.setattr(ffuf_tool, "run_subprocess", fake)

    result = ffuf_tool.run(policy.arsenal, "endpoint_discovery", "http://10.77.0.10:5000", {})

    assert "2 matching path(s)" in result.stdout
    assert "/users" in result.stdout
    assert "/books/v1" in result.stdout
    assert "200" in result.stdout and "401" in result.stdout


def test_output_summary_is_truncated_well_below_the_generous_cap(monkeypatch, policy):
    many_results = [
        {"input": {"FUZZ": f"path{i}"}, "status": 200, "length": 1} for i in range(300)
    ]
    fake = _fake_run_subprocess_writing({"results": many_results})
    monkeypatch.setattr(ffuf_tool, "run_subprocess", fake)

    result = ffuf_tool.run(policy.arsenal, "endpoint_discovery", "http://10.77.0.10:5000", {})

    assert "300 matching path(s)" in result.stdout
    assert "more (truncated)" in result.stdout


def test_missing_or_unreadable_report_is_a_soft_observation_not_a_crash(monkeypatch, policy):
    """ffuf exiting without ever writing its report (e.g. killed, crashed)
    must be reported back as an observation the LLM/report can see, the
    same fail-soft posture analysis.parse_nmap_xml takes on malformed XML
    -- never an uncaught exception that would take the mission down."""

    def fake_run_subprocess(binary, argv, timeout_seconds):
        # Deliberately does NOT write anything to the -o path.
        return _stub_result(argv)

    monkeypatch.setattr(ffuf_tool, "run_subprocess", fake_run_subprocess)

    result = ffuf_tool.run(policy.arsenal, "endpoint_discovery", "http://10.77.0.10:5000", {})
    assert "no readable JSON report" in result.stdout


def test_timed_out_run_is_not_summarized(monkeypatch, policy):
    """On a timeout, whatever run_subprocess itself captured (likely empty,
    per base.run_subprocess's own TimeoutExpired handling) is left alone --
    we never try to read a report file that may not exist or be complete."""

    def fake_run_subprocess(binary, argv, timeout_seconds):
        return _stub_result(argv, returncode=None, stdout="", stderr="timed out", timed_out=True)

    monkeypatch.setattr(ffuf_tool, "run_subprocess", fake_run_subprocess)

    result = ffuf_tool.run(policy.arsenal, "endpoint_discovery", "http://10.77.0.10:5000", {})
    assert result.timed_out is True
    assert result.stdout == ""


def test_output_file_is_cleaned_up_after_the_run(monkeypatch, policy):
    captured_path = {}

    def fake_run_subprocess(binary, argv, timeout_seconds):
        out_path = argv[argv.index("-o") + 1]
        captured_path["path"] = out_path
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"results": []}, f)
        return _stub_result(argv)

    monkeypatch.setattr(ffuf_tool, "run_subprocess", fake_run_subprocess)

    ffuf_tool.run(policy.arsenal, "endpoint_discovery", "http://10.77.0.10:5000", {})

    import os
    assert not os.path.exists(captured_path["path"])


def test_missing_wordlist_file_is_a_policy_error_not_a_silent_skip(monkeypatch, policy, tmp_path):
    monkeypatch.setattr(config, "FFUF_WORDLIST_PATH", tmp_path / "does_not_exist.txt")
    monkeypatch.setattr(ffuf_tool, "run_subprocess", lambda *a, **k: _stub_result([]))

    with pytest.raises(PolicyLoadError, match="wordlist"):
        ffuf_tool.run(policy.arsenal, "endpoint_discovery", "http://10.77.0.10:5000", {})


def test_real_wordlist_file_ships_in_the_repo_and_is_non_trivial():
    """Not a test of ffuf_tool.py itself, but of the policy artifact it
    depends on: config.FFUF_WORDLIST_PATH must resolve to a real, non-empty
    file out of the box, or every ffuf run fails at the check above."""
    assert config.FFUF_WORDLIST_PATH.is_file()
    lines = [
        line.strip() for line in config.FFUF_WORDLIST_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(lines) >= 10
    assert "users" in lines
