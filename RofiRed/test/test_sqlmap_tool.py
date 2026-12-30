"""Unit tests for rofired/agents/tools/sqlmap_tool.py -- no real sqlmap
binary needed (run_subprocess is monkeypatched). Focus: the scoping
guarantee this module's whole docstring is about -- no dump/shell/file flag
is ever reachable from any template here -- plus URL construction and the
verdict-line summary.
"""
from __future__ import annotations

import pytest

from rofired.agents.policy_loader import PolicyLoadError, load_all
from rofired.agents.tools import sqlmap_tool
from rofired.agents.tools.base import ParameterError, ToolResult


@pytest.fixture(scope="module")
def policy():
    return load_all()


def _stub_result(argv, stdout="", timed_out=False):
    return ToolResult(
        tool="sqlmap", template="", argv=argv, returncode=0,
        stdout=stdout, stderr="", timed_out=timed_out, duration_seconds=0.01,
    )


def test_unknown_template_is_rejected(policy):
    with pytest.raises(PolicyLoadError, match="unknown template"):
        sqlmap_tool.run(policy.arsenal, "dump_everything", "http://10.77.0.10:5000", {})


def test_run_builds_the_expected_url_and_fixed_low_risk_argv(monkeypatch, policy):
    captured = {}

    def fake(binary, argv, timeout_seconds):
        captured["binary"] = binary
        captured["argv"] = argv
        return _stub_result(argv)

    monkeypatch.setattr(sqlmap_tool, "run_subprocess", fake)

    result = sqlmap_tool.run(
        policy.arsenal, "detect_get", "http://10.77.0.10:5000",
        {"base_path": "users", "test_param": "id"},
    )

    assert captured["binary"] == "sqlmap"
    argv = captured["argv"]
    assert argv[argv.index("-u") + 1] == "http://10.77.0.10:5000/users?id=1"
    assert argv[argv.index("-p") + 1] == "id"
    assert "--batch" in argv
    assert argv[argv.index("--level") + 1] == "1"
    assert argv[argv.index("--risk") + 1] == "1"
    assert "--technique=BEU" in argv
    assert result.template == "detect_get"


def test_run_never_exposes_a_dump_shell_or_file_flag(monkeypatch, policy):
    captured = {}

    def fake(binary, argv, timeout_seconds):
        captured["argv"] = argv
        return _stub_result(argv)

    monkeypatch.setattr(sqlmap_tool, "run_subprocess", fake)

    sqlmap_tool.run(
        policy.arsenal, "detect_get", "http://10.77.0.10:5000",
        {"base_path": "users", "test_param": "id"},
    )

    forbidden = {
        "--dump", "--dump-all", "--os-shell", "--os-pwn", "--sql-shell",
        "--file-read", "--file-write", "--technique=T", "--technique=S",
    }
    assert forbidden.isdisjoint(captured["argv"])


def test_run_rejects_an_unsafe_base_path(monkeypatch, policy):
    monkeypatch.setattr(sqlmap_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError):
        sqlmap_tool.run(
            policy.arsenal, "detect_get", "http://10.77.0.10:5000",
            {"base_path": "../../etc", "test_param": "id"},
        )


def test_run_requires_both_base_path_and_test_param(monkeypatch, policy):
    monkeypatch.setattr(sqlmap_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError):
        sqlmap_tool.run(policy.arsenal, "detect_get", "http://10.77.0.10:5000", {"base_path": "users"})


def test_output_summary_extracts_the_verdict_lines(monkeypatch, policy):
    raw = (
        "        ___\n"
        "       __H__\n"
        "banner noise here\n"
        "[INFO] testing connection to the target URL\n"
        "[INFO] GET parameter 'id' is vulnerable. Do you want to keep testing (y/N)\n"
        "back-end DBMS: MySQL >= 5.0\n"
    )
    monkeypatch.setattr(sqlmap_tool, "run_subprocess", lambda *a, **k: _stub_result([], stdout=raw))

    result = sqlmap_tool.run(
        policy.arsenal, "detect_get", "http://10.77.0.10:5000",
        {"base_path": "users", "test_param": "id"},
    )

    assert "sqlmap verdict line(s):" in result.stdout
    assert "vulnerable" in result.stdout
    assert "back-end DBMS: MySQL" in result.stdout
    assert "full output:" in result.stdout


def test_output_summary_falls_back_to_the_full_output_when_nothing_matches(monkeypatch, policy):
    raw = "banner noise\nnothing interesting here\n"
    monkeypatch.setattr(sqlmap_tool, "run_subprocess", lambda *a, **k: _stub_result([], stdout=raw))

    result = sqlmap_tool.run(
        policy.arsenal, "detect_get", "http://10.77.0.10:5000",
        {"base_path": "users", "test_param": "id"},
    )
    assert result.stdout == raw


def test_timed_out_run_is_left_unsummarized(monkeypatch, policy):
    monkeypatch.setattr(
        sqlmap_tool, "run_subprocess", lambda *a, **k: _stub_result([], stdout="", timed_out=True),
    )
    result = sqlmap_tool.run(
        policy.arsenal, "detect_get", "http://10.77.0.10:5000",
        {"base_path": "users", "test_param": "id"},
    )
    assert result.timed_out is True
    assert result.stdout == ""
