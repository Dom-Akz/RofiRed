"""Unit tests for rofired/agents/tools/credential_probe_tool.py -- no real
hydra/kerbrute binary needed (run_subprocess is monkeypatched), same
approach as test_kerberos_tool.py/test_ffuf_tool.py. Focus: exactly one
credential pair ever reaches argv (never a wordlist/file flag), the
per-template target restrictions, and that the password is redacted from
everything returned even though (unlike kerberoast) it is the LLM's own
proposed value and so is shown plainly in the approval preview upstream in
guardrail_agent.py, not here.
"""
from __future__ import annotations

import os

import pytest

from rofired.agents.policy_loader import load_all
from rofired.agents.schemas import TargetId
from rofired.agents.tools import credential_probe_tool
from rofired.agents.tools.base import ParameterError, ToolResult


@pytest.fixture(scope="module")
def policy():
    return load_all()


@pytest.fixture()
def linux_scope(policy):
    return policy.scope.get(TargetId.METASPLOITABLE2)


@pytest.fixture()
def goad_scope(policy):
    return policy.scope.get(TargetId.GOAD_MINI)


@pytest.fixture()
def vampi_scope(policy):
    return policy.scope.get(TargetId.VAMPI)


def _stub_result(argv, stdout="", stderr=""):
    return ToolResult(
        tool="credential_probe", template="", argv=argv, returncode=0,
        stdout=stdout, stderr=stderr, timed_out=False, duration_seconds=0.01,
    )


# --------------------------------------------------------------------------- #
# hydra
# --------------------------------------------------------------------------- #

def test_run_hydra_rejects_a_non_metasploitable2_target(monkeypatch, policy, goad_scope):
    monkeypatch.setattr(credential_probe_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError, match="metasploitable2"):
        credential_probe_tool.run_hydra(
            policy.arsenal, goad_scope, "192.168.56.100",
            {"username": "admin", "password_to_test": "pw", "service": "ssh", "evidence_step": 1},
        )


def test_run_hydra_builds_a_single_combo_argv_with_no_wordlist_flags(monkeypatch, policy, linux_scope):
    captured = {}

    def fake(binary, argv, timeout_seconds):
        captured["binary"] = binary
        captured["argv"] = argv
        return _stub_result(argv)

    monkeypatch.setattr(credential_probe_tool, "run_subprocess", fake)

    result = credential_probe_tool.run_hydra(
        policy.arsenal, linux_scope, "192.168.56.111",
        {"username": "admin", "password_to_test": "Sup3r$ecret", "service": "ssh", "evidence_step": 3},
    )

    assert captured["binary"] == "hydra"
    assert captured["argv"] == [
        "-l", "admin", "-p", "Sup3r$ecret", "-t", "1", "-f", "-V", "192.168.56.111", "ssh",
    ]
    for flag in ("-L", "-P", "-C", "-x"):
        assert flag not in captured["argv"]
    assert result.template == "hydra"


def test_run_hydra_redacts_the_password_from_the_returned_result(monkeypatch, policy, linux_scope):
    def fake(binary, argv, timeout_seconds):
        return _stub_result(
            argv, stdout="[22][ssh] host: 192.168.56.111   login: admin   password: Sup3r$ecret",
        )

    monkeypatch.setattr(credential_probe_tool, "run_subprocess", fake)

    result = credential_probe_tool.run_hydra(
        policy.arsenal, linux_scope, "192.168.56.111",
        {"username": "admin", "password_to_test": "Sup3r$ecret", "service": "ssh", "evidence_step": 3},
    )

    assert "Sup3r$ecret" not in result.stdout
    assert "Sup3r$ecret" not in " ".join(result.argv)
    assert "***REDACTED***" in result.stdout
    assert "***REDACTED***" in " ".join(result.argv)


def test_run_hydra_rejects_an_unsafe_username(monkeypatch, policy, linux_scope):
    monkeypatch.setattr(credential_probe_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError):
        credential_probe_tool.run_hydra(
            policy.arsenal, linux_scope, "192.168.56.111",
            {"username": "admin; rm -rf /", "password_to_test": "pw", "service": "ssh", "evidence_step": 1},
        )


def test_run_hydra_requires_the_evidence_step_parameter(monkeypatch, policy, linux_scope):
    monkeypatch.setattr(credential_probe_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError, match="evidence_step"):
        credential_probe_tool.run_hydra(
            policy.arsenal, linux_scope, "192.168.56.111",
            {"username": "admin", "password_to_test": "pw", "service": "ssh"},
        )


# --------------------------------------------------------------------------- #
# kerbrute_spray
# --------------------------------------------------------------------------- #

def test_run_kerbrute_spray_requires_an_ad_domain(monkeypatch, policy, linux_scope):
    monkeypatch.setattr(credential_probe_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError, match="ad_domain"):
        credential_probe_tool.run_kerbrute_spray(
            policy.arsenal, linux_scope, "192.168.56.111",
            {"username": "jsnow", "password_to_test": "pw", "evidence_step": 1},
        )


def test_run_kerbrute_spray_builds_expected_argv_with_a_throwaway_single_line_userlist(
    monkeypatch, policy, goad_scope,
):
    captured = {}

    def fake(binary, argv, timeout_seconds):
        captured["binary"] = binary
        captured["argv"] = list(argv)
        userlist_path = argv[5]
        captured["userlist_contents"] = open(userlist_path, encoding="utf-8").read()
        return _stub_result(argv)

    monkeypatch.setattr(credential_probe_tool, "run_subprocess", fake)

    result = credential_probe_tool.run_kerbrute_spray(
        policy.arsenal, goad_scope, "192.168.56.100",
        {"username": "jsnow", "password_to_test": "Winter!23", "evidence_step": 1},
    )

    assert captured["binary"] == "kerbrute"
    argv = captured["argv"]
    assert argv[0] == "passwordspray"
    assert argv[1:5] == ["--dc", "192.168.56.100", "-d", "sevenkingdoms.local"]
    assert argv[-1] == "Winter!23"
    assert captured["userlist_contents"] == "jsnow\n"
    # the password is scrubbed from the returned result even though the real
    # subprocess call really did use it...
    assert "Winter!23" not in " ".join(result.argv)
    assert "***REDACTED***" in " ".join(result.argv)
    # ...and so is the wrapper-internal temp userlist path (no evidentiary value).
    assert "<tmp-userlist>" in " ".join(result.argv)
    assert result.template == "kerbrute_spray"


def test_run_kerbrute_spray_userlist_temp_file_is_cleaned_up_after_the_run(monkeypatch, policy, goad_scope):
    captured_path = {}

    def fake(binary, argv, timeout_seconds):
        captured_path["path"] = argv[5]
        return _stub_result(argv)

    monkeypatch.setattr(credential_probe_tool, "run_subprocess", fake)

    credential_probe_tool.run_kerbrute_spray(
        policy.arsenal, goad_scope, "192.168.56.100",
        {"username": "jsnow", "password_to_test": "pw", "evidence_step": 1},
    )

    assert not os.path.exists(captured_path["path"])
