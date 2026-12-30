"""Unit tests for rofired/agents/tools/foothold_tool.py -- no real SSH
server needed; `paramiko` itself is monkeypatched with an in-memory fake
that records what was connected to, uploaded, and executed, the same
"swap the whole dependency, assert on what it was handed" approach
test_kerberos_tool.py/test_ffuf_tool.py take with run_subprocess.

Focus: the two per-OS target restrictions (LinPEAS never touches goad_mini,
WinPEAS never touches metasploitable2), the configured-credential/vendored
-script checks, that the real password really is used to connect but never
survives into anything returned to the caller, and that a failed remote
command is a soft observation, not an uncaught crash.
"""
from __future__ import annotations

import pytest

from rofired.agents import config
from rofired.agents.policy_loader import load_all
from rofired.agents.schemas import TargetId
from rofired.agents.tools import foothold_tool
from rofired.agents.tools.base import ParameterError


@pytest.fixture(scope="module")
def policy():
    return load_all()


@pytest.fixture()
def linux_scope(policy):
    return policy.scope.get(TargetId.METASPLOITABLE2)


@pytest.fixture()
def windows_scope(policy):
    return policy.scope.get(TargetId.GOAD_MINI)


@pytest.fixture()
def vampi_scope(policy):
    return policy.scope.get(TargetId.VAMPI)


class _FakeChannel:
    def __init__(self, exit_status):
        self._exit_status = exit_status

    def recv_exit_status(self):
        return self._exit_status


class _FakeOutFile:
    def __init__(self, text, exit_status=0):
        self._data = text.encode("utf-8")
        self.channel = _FakeChannel(exit_status)

    def read(self):
        return self._data


def _make_fake_paramiko(stdout_text="", stderr_text="", exit_status=0, exec_error_on_call=None):
    """A drop-in fake for the `paramiko` module, recording connect/put/exec
    calls into the returned `calls` dict so tests can assert on them.
    `exec_error_on_call` (1-indexed) makes that specific exec_command call
    raise, to exercise the "remote command didn't complete cleanly" path."""
    calls = {"connect": None, "put": None, "exec": [], "closed": False}

    class FakeSFTP:
        def put(self, local_path, remote_path):
            calls["put"] = (local_path, remote_path)

        def close(self):
            pass

    class FakeClient:
        def set_missing_host_key_policy(self, policy_obj):
            pass

        def connect(self, host, port=None, username=None, password=None,
                     timeout=None, banner_timeout=None, auth_timeout=None):
            calls["connect"] = dict(host=host, port=port, username=username, password=password)

        def open_sftp(self):
            return FakeSFTP()

        def exec_command(self, command, timeout=None):
            calls["exec"].append(command)
            if exec_error_on_call == len(calls["exec"]):
                raise OSError("connection reset")
            return (None, _FakeOutFile(stdout_text, exit_status), _FakeOutFile(stderr_text))

        def close(self):
            calls["closed"] = True

    class FakeParamikoModule:
        SSHClient = FakeClient
        AutoAddPolicy = object

    return FakeParamikoModule(), calls


def test_run_linpeas_rejects_a_non_metasploitable2_target(policy, vampi_scope):
    with pytest.raises(ParameterError, match="metasploitable2"):
        foothold_tool.run_linpeas(policy.arsenal, vampi_scope, "10.77.0.10", {})


def test_run_winpeas_rejects_a_non_goad_mini_target(policy, linux_scope):
    with pytest.raises(ParameterError, match="goad_mini"):
        foothold_tool.run_winpeas(policy.arsenal, linux_scope, "192.168.56.111", {})


def test_run_linpeas_refuses_without_a_configured_linux_foothold_credential(monkeypatch, policy, linux_scope):
    # paramiko may genuinely not be installed in a dev/test environment (it's
    # gated behind the Dockerfile's WITH_OFFENSIVE_EXTRAS build arg) -- stub
    # it with any truthy object so this test reaches the credential check
    # that comes after the "is paramiko installed" check, not before it.
    monkeypatch.setattr(foothold_tool, "paramiko", object())
    monkeypatch.setattr(config, "LINUX_FOOTHOLD_USERNAME", None)
    monkeypatch.setattr(config, "LINUX_FOOTHOLD_PASSWORD", None)
    with pytest.raises(ParameterError, match="ROFIRED_LINUX_FOOTHOLD"):
        foothold_tool.run_linpeas(policy.arsenal, linux_scope, "192.168.56.111", {})


def test_run_winpeas_refuses_without_a_configured_windows_foothold_credential(monkeypatch, policy, windows_scope):
    monkeypatch.setattr(foothold_tool, "paramiko", object())
    monkeypatch.setattr(config, "WINDOWS_FOOTHOLD_USERNAME", None)
    monkeypatch.setattr(config, "WINDOWS_FOOTHOLD_PASSWORD", None)
    with pytest.raises(ParameterError, match="ROFIRED_WINDOWS_FOOTHOLD"):
        foothold_tool.run_winpeas(policy.arsenal, windows_scope, "192.168.56.100", {})


def test_run_linpeas_refuses_when_the_vendored_script_is_missing(monkeypatch, policy, linux_scope, tmp_path):
    monkeypatch.setattr(foothold_tool, "paramiko", object())
    monkeypatch.setattr(config, "LINUX_FOOTHOLD_USERNAME", "op")
    monkeypatch.setattr(config, "LINUX_FOOTHOLD_PASSWORD", "op-pass")
    monkeypatch.setattr(config, "LINPEAS_SCRIPT_PATH", tmp_path / "does_not_exist.sh")
    with pytest.raises(ParameterError, match="no script found"):
        foothold_tool.run_linpeas(policy.arsenal, linux_scope, "192.168.56.111", {})


def test_missing_paramiko_dependency_is_a_clear_parameter_error(monkeypatch, policy, linux_scope):
    monkeypatch.setattr(foothold_tool, "paramiko", None)
    with pytest.raises(ParameterError, match="paramiko"):
        foothold_tool.run_linpeas(policy.arsenal, linux_scope, "192.168.56.111", {})


def test_run_linpeas_happy_path_uploads_the_fixed_script_and_redacts_the_password(
    monkeypatch, policy, linux_scope, tmp_path,
):
    script = tmp_path / "linpeas.sh"
    script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    monkeypatch.setattr(config, "LINUX_FOOTHOLD_USERNAME", "op")
    monkeypatch.setattr(config, "LINUX_FOOTHOLD_PASSWORD", "s3cr3t-linux-P@ss")
    monkeypatch.setattr(config, "LINPEAS_SCRIPT_PATH", script)

    fake_module, calls = _make_fake_paramiko(
        stdout_text="s3cr3t-linux-P@ss leaked by accident\n[+] some finding", exit_status=0,
    )
    monkeypatch.setattr(foothold_tool, "paramiko", fake_module)

    result = foothold_tool.run_linpeas(policy.arsenal, linux_scope, "192.168.56.111", {})

    # Connected with the real credential (otherwise auth would fail for real)...
    assert calls["connect"]["username"] == "op"
    assert calls["connect"]["password"] == "s3cr3t-linux-P@ss"
    assert calls["connect"]["host"] == "192.168.56.111"
    # ... uploaded exactly the configured fixed script, nothing LLM-chosen...
    assert calls["put"][0] == str(script)
    assert "/tmp/rofired_linpeas_" in calls["put"][1]
    # ... ran it (chmod +x && execute) and then issued a Linux cleanup command...
    assert any("chmod +x" in c for c in calls["exec"])
    assert any(c.startswith('rm -f "') for c in calls["exec"])
    # ... but the password never survives into anything returned to the caller.
    assert "s3cr3t-linux-P@ss" not in result.stdout
    assert "***REDACTED***" in result.stdout
    assert result.returncode == 0
    assert result.template == "linpeas"


def test_run_winpeas_happy_path_uses_the_windows_remote_path_and_cleanup_command(
    monkeypatch, policy, windows_scope, tmp_path,
):
    script = tmp_path / "winpeas.exe"
    script.write_bytes(b"MZ-fake-exe")
    monkeypatch.setattr(config, "WINDOWS_FOOTHOLD_USERNAME", "op")
    monkeypatch.setattr(config, "WINDOWS_FOOTHOLD_PASSWORD", "s3cr3t-win-P@ss")
    monkeypatch.setattr(config, "WINPEAS_SCRIPT_PATH", script)

    fake_module, calls = _make_fake_paramiko(stdout_text="winpeas output", exit_status=0)
    monkeypatch.setattr(foothold_tool, "paramiko", fake_module)

    result = foothold_tool.run_winpeas(policy.arsenal, windows_scope, "192.168.56.100", {})

    assert "C:\\Windows\\Temp\\rofired_winpeas_" in calls["put"][1]
    assert any(c.startswith('del /f /q "') for c in calls["exec"])
    assert "s3cr3t-win-P@ss" not in result.stdout
    assert result.template == "winpeas"


def test_a_remote_command_that_raises_is_reported_as_timed_out_not_an_uncaught_crash(
    monkeypatch, policy, linux_scope, tmp_path,
):
    script = tmp_path / "linpeas.sh"
    script.write_text("echo hi", encoding="utf-8")
    monkeypatch.setattr(config, "LINUX_FOOTHOLD_USERNAME", "op")
    monkeypatch.setattr(config, "LINUX_FOOTHOLD_PASSWORD", "s3cr3t-linux-P@ss")
    monkeypatch.setattr(config, "LINPEAS_SCRIPT_PATH", script)

    # The 1st exec_command call (the real script run) raises; the 2nd
    # (best-effort cleanup) is swallowed by its own try/except either way.
    fake_module, calls = _make_fake_paramiko(exec_error_on_call=1)
    monkeypatch.setattr(foothold_tool, "paramiko", fake_module)

    result = foothold_tool.run_linpeas(policy.arsenal, linux_scope, "192.168.56.111", {})

    assert result.timed_out is True
    assert "did not complete cleanly" in result.stderr
    assert "s3cr3t-linux-P@ss" not in result.stderr
    # Cleanup was still attempted despite the first call failing.
    assert len(calls["exec"]) == 2
