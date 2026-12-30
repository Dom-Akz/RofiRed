"""Unit tests for rofired/agents/tools/kerberos_tool.py -- no real
GetNPUsers.py/GetUserSPNs.py binary needed (run_subprocess is monkeypatched),
same as the rest of the arsenal's tests don't need a real nmap/whatweb/nikto
install. Focus: the credential handling for kerberoast, since that's the
part that deliberately deviates from MissionPolicy.md 5.2 ("credentials are
findings to report, never keys to use") and needs its own guardrails against
regressions.
"""
import pytest

from rofired.agents import config
from rofired.agents.policy_loader import load_all
from rofired.agents.tools import kerberos_tool
from rofired.agents.tools.base import ParameterError, ToolResult


@pytest.fixture(scope="module")
def policy():
    return load_all()


@pytest.fixture()
def goad_scope(policy):
    from rofired.agents.schemas import TargetId
    return policy.scope.get(TargetId.GOAD_MINI)


def _stub_result(argv, stdout="", stderr=""):
    return ToolResult(
        tool="kerberos", template="", argv=argv, returncode=0,
        stdout=stdout, stderr=stderr, timed_out=False, duration_seconds=0.01,
    )


def test_asrep_roast_builds_expected_argv(monkeypatch, policy, goad_scope):
    captured = {}

    def fake_run_subprocess(binary, argv, timeout_seconds):
        captured["binary"] = binary
        captured["argv"] = argv
        return _stub_result(argv)

    monkeypatch.setattr(kerberos_tool, "run_subprocess", fake_run_subprocess)

    result = kerberos_tool.run_asrep_roast(
        policy.arsenal, goad_scope, "192.168.56.100", {"username": "jsnow"},
    )

    assert captured["binary"] == "GetNPUsers.py"
    assert captured["argv"] == [
        "sevenkingdoms.local/jsnow", "-no-pass", "-dc-ip", "192.168.56.100", "-format", "hashcat",
    ]
    assert result.template == "asrep_roast"


def test_asrep_roast_rejects_unsafe_username(monkeypatch, policy, goad_scope):
    monkeypatch.setattr(kerberos_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError):
        kerberos_tool.run_asrep_roast(
            policy.arsenal, goad_scope, "192.168.56.100",
            {"username": "jsnow; rm -rf /"},
        )


def test_asrep_roast_refuses_without_ad_domain(monkeypatch, policy, goad_scope):
    import dataclasses
    no_domain_scope = dataclasses.replace(goad_scope, ad_domain=None)
    monkeypatch.setattr(kerberos_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError, match="ad_domain"):
        kerberos_tool.run_asrep_roast(
            policy.arsenal, no_domain_scope, "192.168.56.100", {"username": "jsnow"},
        )


def test_kerberoast_refuses_without_configured_foothold(monkeypatch, policy, goad_scope):
    monkeypatch.setattr(config, "AD_FOOTHOLD_USERNAME", None)
    monkeypatch.setattr(config, "AD_FOOTHOLD_PASSWORD", None)
    monkeypatch.setattr(kerberos_tool, "run_subprocess", lambda *a, **k: _stub_result([]))

    with pytest.raises(ParameterError, match="ROFIRED_AD_FOOTHOLD"):
        kerberos_tool.run_kerberoast(
            policy.arsenal, goad_scope, "192.168.56.100", {"username": "svc_backup"},
        )


def test_kerberoast_refuses_username_not_matching_foothold(monkeypatch, policy, goad_scope):
    monkeypatch.setattr(config, "AD_FOOTHOLD_USERNAME", "approved_user")
    monkeypatch.setattr(config, "AD_FOOTHOLD_PASSWORD", "s3cr3t")
    monkeypatch.setattr(kerberos_tool, "run_subprocess", lambda *a, **k: _stub_result([]))

    with pytest.raises(ParameterError, match="operator-approved foothold"):
        kerberos_tool.run_kerberoast(
            policy.arsenal, goad_scope, "192.168.56.100", {"username": "someone_else"},
        )


def test_kerberoast_uses_real_credential_but_never_returns_it(monkeypatch, policy, goad_scope):
    """The subprocess must be called with the REAL password (or the tool
    wouldn't authenticate), but nothing returned from run_kerberoast -- argv,
    stdout, stderr -- may ever contain it, since that return value is what
    gets persisted to the Store's audit log and shown in the operator's
    approval preview."""
    monkeypatch.setattr(config, "AD_FOOTHOLD_USERNAME", "approved_user")
    monkeypatch.setattr(config, "AD_FOOTHOLD_PASSWORD", "s3cr3t-P@ss")

    captured = {}

    def fake_run_subprocess(binary, argv, timeout_seconds):
        captured["binary"] = binary
        captured["argv"] = list(argv)  # the REAL argv the "subprocess" saw
        return _stub_result(
            argv,
            stdout="$krb5tgs$23$*svc_sql$SEVENKINGDOMS.LOCAL$...@...",
            stderr="",
        )

    monkeypatch.setattr(kerberos_tool, "run_subprocess", fake_run_subprocess)

    result = kerberos_tool.run_kerberoast(
        policy.arsenal, goad_scope, "192.168.56.100", {"username": "approved_user"},
    )

    # The real call really did use the real secret (otherwise auth would fail
    # against a real DC) ...
    assert any("s3cr3t-P@ss" in a for a in captured["argv"])
    # ... but it is gone from everything handed back to the caller.
    assert not any("s3cr3t-P@ss" in a for a in result.argv)
    assert "s3cr3t-P@ss" not in result.stdout
    assert "s3cr3t-P@ss" not in result.stderr
    assert "***REDACTED***" in " ".join(result.argv)
    assert "$krb5tgs$" in result.stdout  # the actual finding evidence is untouched
