"""Unit tests for rofired/agents/tools/kerbrute_tool.py (the read-only
'userenum' mode only -- the password-bearing 'passwordspray' mode lives in
credential_probe_tool.py and is tested there instead, so the two are never
confused). No real kerbrute binary needed (run_subprocess is
monkeypatched).
"""
from __future__ import annotations

import pytest

from rofired.agents import config
from rofired.agents.policy_loader import PolicyLoadError, load_all
from rofired.agents.schemas import TargetId
from rofired.agents.tools import kerbrute_tool
from rofired.agents.tools.base import ParameterError, ToolResult


@pytest.fixture(scope="module")
def policy():
    return load_all()


@pytest.fixture()
def goad_scope(policy):
    return policy.scope.get(TargetId.GOAD_MINI)


@pytest.fixture()
def vampi_scope(policy):
    return policy.scope.get(TargetId.VAMPI)


def _stub_result(argv, stdout="", stderr=""):
    return ToolResult(
        tool="kerbrute", template="", argv=argv, returncode=0,
        stdout=stdout, stderr=stderr, timed_out=False, duration_seconds=0.01,
    )


def test_run_userenum_requires_an_ad_domain(monkeypatch, policy, vampi_scope):
    monkeypatch.setattr(kerbrute_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError, match="ad_domain"):
        kerbrute_tool.run_userenum(policy.arsenal, vampi_scope, "10.77.0.10", {})


def test_run_userenum_requires_the_configured_userlist_file(monkeypatch, policy, goad_scope, tmp_path):
    monkeypatch.setattr(config, "KERBRUTE_USERLIST_PATH", tmp_path / "nope.txt")
    monkeypatch.setattr(kerbrute_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(PolicyLoadError, match="candidate-username list"):
        kerbrute_tool.run_userenum(policy.arsenal, goad_scope, "192.168.56.100", {})


def test_run_userenum_builds_the_expected_argv(monkeypatch, policy, goad_scope):
    captured = {}

    def fake(binary, argv, timeout_seconds):
        captured["binary"] = binary
        captured["argv"] = argv
        return _stub_result(argv)

    monkeypatch.setattr(kerbrute_tool, "run_subprocess", fake)

    result = kerbrute_tool.run_userenum(policy.arsenal, goad_scope, "192.168.56.100", {})

    assert captured["binary"] == "kerbrute"
    assert captured["argv"] == [
        "userenum", "--dc", "192.168.56.100", "-d", "sevenkingdoms.local",
        str(config.KERBRUTE_USERLIST_PATH),
    ]
    assert result.template == "userenum"


def test_run_userenum_rejects_any_parameter_since_the_template_declares_none(monkeypatch, policy, goad_scope):
    monkeypatch.setattr(kerbrute_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError, match="unknown parameter"):
        kerbrute_tool.run_userenum(policy.arsenal, goad_scope, "192.168.56.100", {"username": "jsnow"})


def test_real_userlist_file_ships_in_the_repo_and_is_non_trivial():
    """Not a test of kerbrute_tool.py itself, but of the policy artifact it
    depends on: config.KERBRUTE_USERLIST_PATH must resolve to a real,
    non-empty file out of the box, or every userenum run fails at the check
    above."""
    assert config.KERBRUTE_USERLIST_PATH.is_file()
    lines = [
        line.strip() for line in config.KERBRUTE_USERLIST_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(lines) >= 5
