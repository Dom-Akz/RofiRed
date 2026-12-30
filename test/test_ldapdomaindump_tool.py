"""Unit tests for rofired/agents/tools/ldapdomaindump_tool.py -- no real
ldapdomaindump binary needed (run_subprocess is monkeypatched). Focus: the
anonymous-vs-credentialed bind choice (never an LLM-supplied credential
either way), password redaction, that the JSON dump is summarised into a
compact, readable form, and that the temporary output directory is always
cleaned up.
"""
from __future__ import annotations

import json
import os

import pytest

from rofired.agents import config
from rofired.agents.policy_loader import load_all
from rofired.agents.schemas import TargetId
from rofired.agents.tools import ldapdomaindump_tool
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
        tool="ldapdomaindump", template="", argv=argv, returncode=0,
        stdout=stdout, stderr=stderr, timed_out=False, duration_seconds=0.01,
    )


def test_run_dump_requires_an_ad_domain(monkeypatch, policy, vampi_scope):
    monkeypatch.setattr(ldapdomaindump_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError, match="ad_domain"):
        ldapdomaindump_tool.run_dump(policy.arsenal, vampi_scope, "10.77.0.10", {})


def test_run_dump_rejects_any_parameter_since_the_template_declares_none(monkeypatch, policy, goad_scope):
    monkeypatch.setattr(config, "AD_FOOTHOLD_USERNAME", None)
    monkeypatch.setattr(config, "AD_FOOTHOLD_PASSWORD", None)
    monkeypatch.setattr(ldapdomaindump_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError, match="unknown parameter"):
        ldapdomaindump_tool.run_dump(policy.arsenal, goad_scope, "192.168.56.100", {"username": "x"})


def test_run_dump_attempts_an_anonymous_bind_when_no_credential_is_configured(monkeypatch, policy, goad_scope):
    monkeypatch.setattr(config, "AD_FOOTHOLD_USERNAME", None)
    monkeypatch.setattr(config, "AD_FOOTHOLD_PASSWORD", None)
    captured = {}

    def fake(binary, argv, timeout_seconds):
        captured["argv"] = argv
        return _stub_result(argv)

    monkeypatch.setattr(ldapdomaindump_tool, "run_subprocess", fake)

    result = ldapdomaindump_tool.run_dump(policy.arsenal, goad_scope, "192.168.56.100", {})

    argv = captured["argv"]
    assert argv[argv.index("-u") + 1] == ""
    assert argv[argv.index("-p") + 1] == ""
    assert "anonymous bind" in result.stdout


def test_run_dump_binds_with_the_configured_foothold_credential_and_redacts_it(monkeypatch, policy, goad_scope):
    monkeypatch.setattr(config, "AD_FOOTHOLD_USERNAME", "svc_backup")
    monkeypatch.setattr(config, "AD_FOOTHOLD_PASSWORD", "S3cr3t-AD!")
    captured = {}

    def fake(binary, argv, timeout_seconds):
        captured["argv"] = argv
        return _stub_result(argv, stdout="bind OK using S3cr3t-AD! apparently")

    monkeypatch.setattr(ldapdomaindump_tool, "run_subprocess", fake)

    result = ldapdomaindump_tool.run_dump(policy.arsenal, goad_scope, "192.168.56.100", {})

    argv = captured["argv"]
    assert argv[argv.index("-u") + 1] == "sevenkingdoms.local\\svc_backup"
    assert "bound with the configured AD foothold credential" in result.stdout
    assert "S3cr3t-AD!" not in result.stdout
    assert "S3cr3t-AD!" not in " ".join(result.argv)
    assert "***REDACTED***" in result.stdout


def test_run_dump_summarizes_the_json_output_files(monkeypatch, policy, goad_scope):
    monkeypatch.setattr(config, "AD_FOOTHOLD_USERNAME", None)
    monkeypatch.setattr(config, "AD_FOOTHOLD_PASSWORD", None)

    def fake(binary, argv, timeout_seconds):
        out_dir = argv[argv.index("-o") + 1]
        with open(os.path.join(out_dir, "domain_users.json"), "w", encoding="utf-8") as f:
            json.dump([
                {"attributes": {"sAMAccountName": ["jsnow"]}},
                {"attributes": {"sAMAccountName": ["nstark"]}},
            ], f)
        return _stub_result(argv)

    monkeypatch.setattr(ldapdomaindump_tool, "run_subprocess", fake)

    result = ldapdomaindump_tool.run_dump(policy.arsenal, goad_scope, "192.168.56.100", {})

    assert "users: 2" in result.stdout
    assert "jsnow" in result.stdout
    assert "nstark" in result.stdout


def test_run_dump_falls_back_gracefully_when_json_is_missing_or_malformed(monkeypatch, policy, goad_scope):
    monkeypatch.setattr(config, "AD_FOOTHOLD_USERNAME", None)
    monkeypatch.setattr(config, "AD_FOOTHOLD_PASSWORD", None)

    def fake(binary, argv, timeout_seconds):
        out_dir = argv[argv.index("-o") + 1]
        with open(os.path.join(out_dir, "domain_users.json"), "w", encoding="utf-8") as f:
            f.write("not valid json{{{")
        return _stub_result(argv)

    monkeypatch.setattr(ldapdomaindump_tool, "run_subprocess", fake)

    result = ldapdomaindump_tool.run_dump(policy.arsenal, goad_scope, "192.168.56.100", {})
    assert "no recognisable JSON output" in result.stdout


def test_run_dump_output_directory_is_cleaned_up_after_the_run(monkeypatch, policy, goad_scope):
    monkeypatch.setattr(config, "AD_FOOTHOLD_USERNAME", None)
    monkeypatch.setattr(config, "AD_FOOTHOLD_PASSWORD", None)
    captured_dir = {}

    def fake(binary, argv, timeout_seconds):
        out_dir = argv[argv.index("-o") + 1]
        captured_dir["path"] = out_dir
        return _stub_result(argv)

    monkeypatch.setattr(ldapdomaindump_tool, "run_subprocess", fake)
    ldapdomaindump_tool.run_dump(policy.arsenal, goad_scope, "192.168.56.100", {})

    assert not os.path.exists(captured_dir["path"])
