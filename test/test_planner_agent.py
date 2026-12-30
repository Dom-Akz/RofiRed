"""Unit tests for Agent 1 of 3 (PlannerAgent), in isolation from the graph:
just the "ask the LLM for the next AgentDecision, log the attempt" contract
-- see rofired/agents/planner_agent.py's module docstring.
"""
from rofired.agents.graph import MissionRuntime
from rofired.agents.llm_client import ChatMessage
from rofired.agents.policy_loader import load_all
from rofired.agents.schemas import AgentDecision, Decision
from rofired.db.store import Store


class _StubLLM:
    model = "stub-planner-model"

    def __init__(self, decision):
        self.decision = decision
        self.seen_prompt = None
        self.seen_conversation = None

    def decide(self, system_prompt, conversation, on_attempt=None):
        self.seen_prompt = system_prompt
        self.seen_conversation = conversation
        if on_attempt:
            on_attempt(1, '{"decision": "finish"}', True, None, 7, "prompt-text")
        return self.decision


def _mission(tmp_path, name="planner.db"):
    store = Store(tmp_path / name)
    mission_id = store.start_mission("vampi", "start", "stub-planner-model", {}, {})
    return store, mission_id


def test_planner_returns_the_llms_decision_unchanged(tmp_path):
    policy = load_all()
    store, mission_id = _mission(tmp_path)
    stub = _StubLLM(AgentDecision(decision=Decision.FINISH, justification="nothing to do"))
    runtime = MissionRuntime(policy, store, llm=stub)

    decision = runtime.planner.propose_next_action(
        mission_id, 1, [ChatMessage("user", "start the mission")]
    )

    assert decision.decision == Decision.FINISH
    assert decision.justification == "nothing to do"
    # The Planner hands the LLM exactly the conversation and system prompt it
    # was given -- it does not add, drop or reorder anything.
    assert stub.seen_prompt == runtime.system_prompt
    assert [m.content for m in stub.seen_conversation] == ["start the mission"]
    store.close()


def test_planner_logs_every_attempt_to_the_store(tmp_path):
    policy = load_all()
    store, mission_id = _mission(tmp_path)
    stub = _StubLLM(AgentDecision(decision=Decision.FINISH, justification="done"))
    runtime = MissionRuntime(policy, store, llm=stub)

    runtime.planner.propose_next_action(mission_id, 3, [ChatMessage("user", "start")])

    row = store.con.execute(
        "SELECT * FROM llm_calls WHERE mission_id=? AND step=?", (mission_id, 3)
    ).fetchone()
    assert row is not None
    assert row["attempt"] == 1
    assert row["model"] == "stub-planner-model"
    assert row["valid"] == 1
    assert row["duration_ms"] == 7
    assert row["response_raw"] == '{"decision": "finish"}'
    store.close()


def test_planner_never_writes_anything_guardrail_or_execution_shaped(tmp_path):
    """Pins the separation of concerns this split exists for: the only
    thing the Planner ever writes to the Store is the llm_calls audit row
    -- no actions row, no executions row. Proposing, validating and running
    an action are GuardrailAgent's job, not the Planner's."""
    policy = load_all()
    store, mission_id = _mission(tmp_path)
    stub = _StubLLM(AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="whatweb",
        parameters={"template": "fingerprint"}, level="N0", justification="fingerprint it",
    ))
    runtime = MissionRuntime(policy, store, llm=stub)

    runtime.planner.propose_next_action(mission_id, 1, [ChatMessage("user", "start")])

    assert store.con.execute("SELECT COUNT(*) AS c FROM actions").fetchone()["c"] == 0
    assert store.con.execute("SELECT COUNT(*) AS c FROM executions").fetchone()["c"] == 0
    store.close()
