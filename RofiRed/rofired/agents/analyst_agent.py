"""Agent 3 of 3: Analyst / Reporter.

This is "3 agents instead of one" (see README_AGENTS.md's "Agent split"
note): before this round, turning a tool's raw output into structured
signal -- nmap XML into Host/Service rows, a recovered Kerberos hash into a
Finding, a suspicious pattern into a logged `injection_attempt` observation
-- happened inline at the tail of `graph.py`'s `_run_and_fold_in`, and the
end-of-mission CVE correlation + report generation happened inline in its
`prioritize_and_report` node. Moved here verbatim -- logic unchanged, just
named and bounded -- because both are the same responsibility: interpreting
what already happened, never deciding or doing anything to a target.

This agent never touches a target, never runs a tool, and never decides
whether anything is allowed -- it only ever reads what `GuardrailAgent`
already executed and already logged. That narrow surface is what makes it
the safest of the three to run with a different (even more permissive or
larger) model later, or no model at all -- `analysis.py`'s functions this
agent calls are plain, deterministic Python, not LLM calls.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from rofired.agents import analysis
from rofired.agents.guardrails import GuardrailResult
from rofired.agents.prompt_injection import scan_for_injection
from rofired.agents.schemas import AgentDecision

if TYPE_CHECKING:  # pragma: no cover - import cycle guard only
    from rofired.agents.graph import MissionRuntime


class AnalystAgent:
    def __init__(self, runtime: "MissionRuntime"):
        self.runtime = runtime

    def record_execution_analysis(
        self,
        mission_db_id: int,
        decision: AgentDecision,
        guardrail: GuardrailResult,
        execution_id: int,
        stdout: str,
    ) -> None:
        """Called once per executed action, right after `GuardrailAgent`
        records the execution. Scans for prompt injection (section 7),
        turns nmap XML into Host/Service rows (section 3 step 2), and -- a
        recovered Kerberos hash, a hashcat-cracked password, and a confirmed
        working credential_probe pair are each Findings to report, never a
        key the agent reuses (MissionPolicy.md section 5.2) -- records
        each of those too."""
        store = self.runtime.store

        scan = scan_for_injection(stdout)
        if scan.suspicious:
            store.add_observation(
                mission_db_id, "injection_attempt", f"patterns matched: {scan.matched}",
                subject=decision.tool, execution_id=execution_id,
            )

        if decision.tool == "nmap" and decision.target_id:
            hosts, services = analysis.parse_nmap_xml(decision.target_id, stdout)
            for s in services:
                store.remember_service(
                    mission_db_id, s.ip, s.port, proto=s.protocol,
                    name=s.name, product=s.product, version=s.version, execution_id=execution_id,
                    hostname=(hosts[0].hostnames[0] if hosts and hosts[0].hostnames else None),
                )
            if hosts and not services:
                # Host-discovery-only result: Store's schema ties a host row
                # to at least one service row, so a pure "-sn" sweep with no
                # open ports found is recorded in the execution's own
                # stdout/log but not separately in the hosts table.
                #
                # The wording here matters more than it looks: "-sn" is a
                # ping sweep that never scans ports at all, by design -- it
                # says nothing about whether any port is open. A smaller/
                # local model reading an earlier, more clipped version of
                # this message ("no open ports recorded") read that as "this
                # host has no open ports" and stalled instead of running a
                # real port scan next, even against real-world hosts that do
                # have ports open. Spell out both the "this never checked
                # ports" caveat and the concrete next action/template name,
                # so the next planning step doesn't depend on the model
                # already knowing nmap's own semantics.
                store.add_observation(
                    mission_db_id, "observation",
                    f"host discovery (ping sweep only, -sn) found {len(hosts)} host(s) up: "
                    f"{', '.join(h.ip for h in hosts)}. This did NOT scan any ports -- it cannot "
                    f"tell you whether ports are open or closed. To find open ports, run nmap's "
                    f"'tcp_connect_scan' template next with a wide port range, e.g. "
                    f"parameters={{'template': 'tcp_connect_scan', 'ports': '1-65535'}} (or a common-ports "
                    f"list like '21,22,23,25,80,110,139,143,445,3306,5432,6667,8009,8180' for a faster "
                    f"first pass), then 'version_detection' on whichever ports that scan reports open.",
                    subject="nmap", execution_id=execution_id,
                )

        if decision.tool == "kerberos":
            username = guardrail.validated_parameters.get("username", "?")
            analysis.record_kerberos_finding(
                store, mission_db_id, execution_id,
                guardrail.template.name if guardrail.template else "",
                username, guardrail.resolved_host, stdout,
            )

        if decision.tool == "hashcat":
            analysis.record_cracked_password_finding(
                store, mission_db_id, execution_id,
                guardrail.template.name if guardrail.template else "",
                stdout,
            )

        if decision.tool == "credential_probe":
            analysis.record_credential_probe_finding(
                store, mission_db_id, execution_id,
                guardrail.template.name if guardrail.template else "",
                guardrail.resolved_host, stdout,
            )

        if decision.tool == "record_finding":
            analysis.record_llm_finding(store, mission_db_id, decision, stdout)

    def finalize(self, mission_db_id: int, target_id: str) -> str:
        """Called once, at mission end (`graph.py`'s `wrap_up` node): the
        batch CVE<->service correlation pass (not idempotent -- see
        `analysis.correlate_cve_findings`'s own docstring for why this must
        run exactly once per mission) followed by the final Markdown report
        (MissionPolicy.md section 12)."""
        from rofired.reporting.report_generator import generate_report

        analysis.correlate_cve_findings(self.runtime.store, mission_db_id)
        return generate_report(self.runtime.policy, self.runtime.store, mission_db_id, target_id)
