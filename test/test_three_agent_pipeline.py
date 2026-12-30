"""Integration tests for the 3-agent split as a whole.

Unlike test_graph_smoke.py (which proves graph.py's node wiring still
works), these tests prove the architecture itself: PlannerAgent,
GuardrailAgent and AnalystAgent are independently composable objects, not
just hidden internals of graph.py -- they can be driven directly, one turn
at a time, with no MissionState or build_graph() involved at all. The last
test then runs one full mission through build_graph() to show all three
agents cooperating exactly as graph.py wires them in practice.
"""
import json

from rofired.agents.graph import MissionRuntime, build_graph
from rofired.agents.guardrails import GuardrailVerdict
from rofired.agents.llm_client import ChatMessage
from rofired.agents.policy_loader import load_all
from rofired.agents.schemas import AgentDecision, Decision
from rofired.agents.tools import nmap_tool
from rofired.agents.tools.base import ToolResult
from rofired.db.store import Store

SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.77.0.10" addrtype="ipv4"/>
    <hostnames><hostname name="vampi.local" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="5000">
        <state state="open"/>
        <service name="http" product="Werkzeug httpd" version="2.0.1" extrainfo="Python 3.9"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class _ScriptedLLM:
    """Returns one AgentDecision per call, in order -- a minimal stand-in
    for qwen3:8b that makes the pipeline's behaviour deterministic."""

    model = "stub-pipeline"

    def __init__(self, decisions):
        self._decisions = list(decisions)

    def decide(self, system_prompt, conversation, on_attempt=None):
        decision = self._decisions.pop(0)
        if on_attempt:
            on_attempt(1, decision.model_dump_json(), True, None, 1, "prompt")
        return decision


def _runtime(tmp_path, llm, name="pipeline.db", target_id="vampi"):
    policy = load_all()
    store = Store(tmp_path / name)
    mission_id = store.start_mission(target_id, "start the mission", llm.model, {}, {})
    return MissionRuntime(policy, store, llm=llm), store, mission_id


def test_the_three_agents_run_one_real_turn_with_no_graph_involved(tmp_path, monkeypatch):
    """Proves the architecture itself, not graph.py's wiring of it."""

    def fake_nmap(arsenal, template_name, host, parameters):
        return ToolResult(
            tool="nmap", template=template_name, argv=["nmap", "-sV", host],
            returncode=0, stdout=SAMPLE_NMAP_XML, stderr="", timed_out=False, duration_seconds=1.2,
        )
    monkeypatch.setattr(nmap_tool, "run", fake_nmap)

    planned = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="nmap",
        parameters={"template": "version_detection", "ports": "5000"}, level="N1",
        justification="map open ports before anything else",
    )
    runtime, store, mission_id = _runtime(tmp_path, _ScriptedLLM([planned]))

    # Agent 1: Planner decides.
    decision = runtime.planner.propose_next_action(mission_id, 1, [ChatMessage("user", "start")])
    assert decision.tool == "nmap"

    # Agent 2: Guardrail validates, then executes + records.
    action_id = store.propose_action(
        mission_id, 1, decision.tool, decision.target_id, decision.parameters,
        decision.level, decision.justification, decision.expected_evidence,
    )
    guardrail = runtime.guardrail_agent.validate(decision)
    assert guardrail.verdict != GuardrailVerdict.BLOCKED
    store.guardrail_verdict(action_id, guardrail.computed_level.value, True)
    record = runtime.guardrail_agent.run_and_record(action_id, decision, guardrail)

    # Agent 3: Analyst turns that execution into structured signal.
    runtime.analyst.record_execution_analysis(
        mission_id, decision, guardrail, record.execution_id, record.stdout
    )

    service = store.con.execute("SELECT * FROM services").fetchone()
    assert service is not None
    assert service["port"] == 5000
    assert service["product"] == "Werkzeug httpd"
    store.close()


def test_the_guardrail_agent_blocks_an_out_of_scope_tool_even_when_driven_directly(tmp_path):
    """The safety boundary lives in GuardrailAgent itself, not in graph.py's
    wiring of it: this calls runtime.guardrail_agent.validate() directly,
    with no graph, no plan() node, nothing else involved."""
    runtime, store, _ = _runtime(tmp_path, _ScriptedLLM([]), name="pipeline_blocked.db")

    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="hydra",
        parameters={"template": "bruteforce"}, level="N1",
        justification="a tool with no arsenal.json template at all",
    )

    guardrail = runtime.guardrail_agent.validate(decision)

    assert guardrail.verdict == GuardrailVerdict.BLOCKED
    store.close()


def test_full_mission_through_build_graph_exercises_all_three_agents_and_produces_a_report(tmp_path, monkeypatch):
    """Same three agents as above, but driven the way the real system
    actually runs them: through build_graph(), end to end, from a fresh
    mission to a finished report."""

    def fake_nmap(arsenal, template_name, host, parameters):
        return ToolResult(
            tool="nmap", template=template_name, argv=["nmap", "-sV", host],
            returncode=0, stdout=SAMPLE_NMAP_XML, stderr="", timed_out=False, duration_seconds=1.2,
        )
    monkeypatch.setattr(nmap_tool, "run", fake_nmap)

    planned = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="nmap",
        parameters={"template": "version_detection", "ports": "5000"}, level="N1",
        justification="map open ports",
    )
    finished = AgentDecision(decision=Decision.FINISH, justification="recon complete")
    runtime, store, mission_id = _runtime(tmp_path, _ScriptedLLM([planned, finished]), name="pipeline_full.db")
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_id, "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    result = graph.invoke(state)

    assert result["status"] == "finished"
    assert "RofiRed Pentest Report" in result["report_markdown"]
    executed = store.con.execute(
        "SELECT * FROM actions WHERE mission_id=? AND tool='nmap'", (mission_id,)
    ).fetchone()
    assert executed["status"] == "executed"
    service = store.con.execute("SELECT * FROM services").fetchone()
    assert service is not None and service["port"] == 5000
    store.close()
