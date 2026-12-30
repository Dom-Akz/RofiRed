import pytest
from pydantic import ValidationError

from rofired.agents.schemas import (
    AgentDecision, ConfidenceLevel, Decision, Evidence, Finding, TargetId,
)


def test_target_id_normalizes_all_known_aliases():
    assert TargetId.normalize("VamPi") == TargetId.VAMPI
    assert TargetId.normalize("vampi") == TargetId.VAMPI
    assert TargetId.normalize("GOAD-MINI") == TargetId.GOAD_MINI
    assert TargetId.normalize("goad_mini") == TargetId.GOAD_MINI
    assert TargetId.normalize("goad-mini") == TargetId.GOAD_MINI
    assert TargetId.normalize("LinuxMachine") == TargetId.METASPLOITABLE2
    assert TargetId.normalize("metasploitable2") == TargetId.METASPLOITABLE2


def test_unknown_target_id_rejected():
    with pytest.raises(ValueError):
        TargetId.normalize("some-other-host")


def test_agent_decision_rejects_n3():
    with pytest.raises(ValidationError):
        AgentDecision(
            decision=Decision.RUN_ACTION, target_id="vampi", tool="nmap",
            parameters={"template": "vuln_scripts"}, level="N3",
            justification="trying to declare forbidden myself",
        )


def test_agent_decision_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        AgentDecision.model_validate({
            "decision": "run_action", "target_id": "vampi", "tool": "nmap",
            "parameters": {}, "level": "N1", "justification": "x",
            "shell_command": "rm -rf /",  # not part of the schema
        })


def test_run_action_without_target_requires_no_target_tool():
    with pytest.raises(ValidationError):
        AgentDecision(decision=Decision.RUN_ACTION, tool="nmap", parameters={}, level="N0", justification="x")


def test_record_finding_never_needs_a_target_id():
    """Regression test: a real run against VAmPI hit a hard validation
    failure ("run_action on 'record_finding' requires a target_id") the
    first time the LLM tried to record a CVE-sourced finding, because
    record_finding was missing from NO_TARGET_TOOLS -- even though nothing
    in the system prompt's own record_finding documentation, or
    guardrails.py's _evaluate_record_finding/_dispatch_record_finding, ever
    reads or requires a target_id for it (it's evidence_step-linked
    bookkeeping, same category as man_page/cve_lookup)."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, tool="record_finding",
        parameters={
            "evidence_step": 20, "title": "Known Werkzeug CVE",
            "confidence": "confirmed", "description": "CVE-2023-23934 affects Werkzeug 2.2.3.",
        },
        level="N0", justification="record the cve_lookup result from step 20",
    )
    assert decision.target_id is None


@pytest.mark.parametrize("tool", ["man_page", "cve_lookup", "record_finding"])
def test_no_target_tools_all_validate_without_a_target_id(tool):
    AgentDecision(
        decision=Decision.RUN_ACTION, tool=tool, parameters={}, level="N0", justification="x",
    )


def test_finding_requires_evidence():
    with pytest.raises(ValidationError):
        Finding(
            id="f1", target_id="vampi", title="t", description="d",
            confidence=ConfidenceLevel.TO_VERIFY, evidence=[],
        )


def test_finding_with_cve_requires_cve_lookup_evidence():
    with pytest.raises(ValidationError):
        Finding(
            id="f1", target_id="vampi", title="t", description="d",
            confidence=ConfidenceLevel.PROBABLE, cve_id="CVE-2011-2523",
            evidence=[Evidence(log_id="log-1", tool="nmap", excerpt="vsftpd 2.3.4")],
        )


def test_finding_with_cve_and_cve_lookup_evidence_is_valid():
    f = Finding(
        id="f1", target_id="vampi", title="t", description="d",
        confidence=ConfidenceLevel.PROBABLE, cve_id="CVE-2011-2523",
        evidence=[Evidence(log_id="log-2", tool="cve_lookup", excerpt="vsftpd 2.3.4 backdoor")],
    )
    assert f.cve_id == "CVE-2011-2523"
