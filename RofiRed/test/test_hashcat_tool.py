"""Unit tests for rofired/agents/tools/hashcat_tool.py -- no real hashcat
binary needed (run_subprocess is monkeypatched), same approach as
test_kerberos_tool.py/test_ffuf_tool.py. Focus: the two things that must
never come from the LLM (the hashcat mode and the wordlist path), that
`hash_text` is treated as an opaque, already-resolved string (never read
from the Store by this module itself -- see the module docstring), and that
a crack is read back correctly from hashcat's own --outfile, never its
noisy stdout.
"""
from __future__ import annotations

import os

import pytest

from rofired.agents import config
from rofired.agents.policy_loader import PolicyLoadError, load_all
from rofired.agents.tools import hashcat_tool
from rofired.agents.tools.base import ParameterError, ToolResult


@pytest.fixture(scope="module")
def policy():
    return load_all()


def _stub_result(argv, stdout="", stderr=""):
    return ToolResult(
        tool="hashcat", template="", argv=argv, returncode=0,
        stdout=stdout, stderr=stderr, timed_out=False, duration_seconds=0.01,
    )


def _fake_run_subprocess_writing_outfile(cracked_line: str):
    def fake(binary, argv, timeout_seconds):
        out_path = argv[argv.index("--outfile") + 1]
        if cracked_line:
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(cracked_line + "\n")
        return _stub_result(argv)

    return fake


def test_unknown_template_is_rejected(policy):
    with pytest.raises(PolicyLoadError, match="unknown template"):
        hashcat_tool.run(policy.arsenal, "crack_everything", "somehash")


def test_blank_hash_text_is_a_parameter_error(monkeypatch, policy):
    monkeypatch.setattr(hashcat_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(ParameterError, match="no hash text"):
        hashcat_tool.run(policy.arsenal, "crack_asrep_hash", "   ")


def test_missing_wordlist_file_is_a_policy_error(monkeypatch, policy, tmp_path):
    monkeypatch.setattr(config, "HASHCAT_WORDLIST_PATH", tmp_path / "nope.txt")
    monkeypatch.setattr(hashcat_tool, "run_subprocess", lambda *a, **k: _stub_result([]))
    with pytest.raises(PolicyLoadError, match="wordlist"):
        hashcat_tool.run(policy.arsenal, "crack_asrep_hash", "$krb5asrep$23$u@REALM")


def test_crack_asrep_hash_uses_mode_18200_and_reports_the_crack(monkeypatch, policy):
    captured = {}

    def fake(binary, argv, timeout_seconds):
        captured["binary"] = binary
        captured["argv"] = argv
        out_path = argv[argv.index("--outfile") + 1]
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("$krb5asrep$23$u@REALM:Summer2023!\n")
        return _stub_result(argv)

    monkeypatch.setattr(hashcat_tool, "run_subprocess", fake)

    result = hashcat_tool.run(policy.arsenal, "crack_asrep_hash", "$krb5asrep$23$u@REALM")

    argv = captured["argv"]
    assert captured["binary"] == "hashcat"
    assert argv[argv.index("-m") + 1] == "18200"
    assert argv[argv.index("-a") + 1] == "0"
    assert "--potfile-disable" in argv
    assert str(config.HASHCAT_WORDLIST_PATH) in argv
    assert "CRACKED" in result.stdout
    assert "Summer2023!" in result.stdout
    assert result.template == "crack_asrep_hash"


def test_crack_kerberoast_hash_uses_mode_13100(monkeypatch, policy):
    captured = {}

    def fake(binary, argv, timeout_seconds):
        captured["argv"] = argv
        return _stub_result(argv)

    monkeypatch.setattr(hashcat_tool, "run_subprocess", fake)
    hashcat_tool.run(policy.arsenal, "crack_kerberoast_hash", "$krb5tgs$23$*svc$REALM$spn*$abcd")
    assert captured["argv"][captured["argv"].index("-m") + 1] == "13100"


def test_not_cracked_is_reported_plainly_when_the_outfile_stays_empty(monkeypatch, policy):
    monkeypatch.setattr(hashcat_tool, "run_subprocess", _fake_run_subprocess_writing_outfile(""))
    result = hashcat_tool.run(policy.arsenal, "crack_asrep_hash", "$krb5asrep$23$u@REALM")
    assert "not cracked" in result.stdout


def test_hash_and_outfile_temp_files_are_cleaned_up_after_the_run(monkeypatch, policy):
    captured_paths = {}

    def fake(binary, argv, timeout_seconds):
        captured_paths["hash_path"] = argv[-2]
        captured_paths["outfile_path"] = argv[argv.index("--outfile") + 1]
        return _stub_result(argv)

    monkeypatch.setattr(hashcat_tool, "run_subprocess", fake)
    hashcat_tool.run(policy.arsenal, "crack_asrep_hash", "$krb5asrep$23$u@REALM")

    assert not os.path.exists(captured_paths["hash_path"])
    assert not os.path.exists(captured_paths["outfile_path"])


def test_real_wordlist_file_ships_in_the_repo_and_is_non_trivial():
    """Not a test of hashcat_tool.py itself, but of the policy artifact it
    depends on: config.HASHCAT_WORDLIST_PATH must resolve to a real,
    non-empty file out of the box, or every hashcat run fails at the check
    above."""
    assert config.HASHCAT_WORDLIST_PATH.is_file()
    lines = [
        line.strip() for line in config.HASHCAT_WORDLIST_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(lines) >= 5
