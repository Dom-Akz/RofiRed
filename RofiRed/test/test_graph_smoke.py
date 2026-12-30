"""End-to-end smoke test for the LangGraph mission graph against the real
Store (rofired/db/store.py), without a real Ollama server or real
nmap/whatweb/nikto binaries: a stub LLM client that immediately decides
`finish` is enough to exercise plan -> wrap_up -> report generation, and
proves the graph actually compiles and runs under langgraph against the
real database -- not just that the individual modules import.
"""
import json

from rofired.agents.graph import MissionRuntime, build_graph
from rofired.agents.policy_loader import load_all
from rofired.agents.schemas import AgentDecision, Decision
from rofired.agents.tools import ffuf_tool, kerberos_tool, whatweb_tool
from rofired.agents.tools.base import ToolResult
from rofired.db.store import Store


class _StubLLM:
    """Always finishes immediately -- enough to drive the graph through
    plan -> wrap_up without needing a real model or any tool binary."""

    model = "stub-model"

    def decide(self, system_prompt, conversation, on_attempt=None):
        if on_attempt:
            on_attempt(1, '{"decision": "finish"}', True, None, 1, "prompt")
        return AgentDecision(decision=Decision.FINISH, justification="nothing left to test in this smoke test")


def _start(store, target_id="vampi"):
    return store.start_mission(target_id, "start the mission", "stub-model", {}, {})


def test_graph_compiles_and_runs_to_finish(tmp_path):
    policy = load_all()
    store = Store(tmp_path / "smoke.db")
    mission_db_id = _start(store)

    runtime = MissionRuntime(policy, store, llm=_StubLLM())
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_db_id,
        "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start the mission"}],
        "iteration": 0,
        "status": "running",
    }
    result = graph.invoke(state)

    assert result["status"] == "finished"
    assert "RofiRed Pentest Report" in result["report_markdown"]
    store.close()


def test_graph_blocks_an_out_of_scope_proposal_then_finishes(tmp_path):
    """A decision stream of [bad action] -> [finish] must log the blocked
    action in the Store and still reach the report, proving the 'blocked ->
    feedback -> replan' loop (not just the happy path) actually works end
    to end against the real schema's CHECK constraints and triggers."""

    class _StubLLMWithOneBadAction:
        model = "stub-model"

        def __init__(self):
            self.calls = 0

        def decide(self, system_prompt, conversation, on_attempt=None):
            self.calls += 1
            if on_attempt:
                on_attempt(1, "{}", True, None, 1, "prompt")
            if self.calls == 1:
                return AgentDecision(
                    decision=Decision.RUN_ACTION, target_id="vampi", tool="hydra",
                    parameters={"template": "bruteforce"}, level="N1",
                    justification="try a tool that isn't in the arsenal",
                )
            return AgentDecision(decision=Decision.FINISH, justification="done after the rejection")

    policy = load_all()
    store = Store(tmp_path / "smoke2.db")
    mission_db_id = _start(store)
    runtime = MissionRuntime(policy, store, llm=_StubLLMWithOneBadAction())
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_db_id, "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    result = graph.invoke(state)

    assert result["status"] == "finished"
    blocked = store.con.execute(
        "SELECT * FROM actions WHERE mission_id=? AND status='blocked'", (mission_db_id,)
    ).fetchall()
    assert len(blocked) == 1
    assert blocked[0]["tool"] == "hydra"
    assert store.verify_chain(mission_db_id) == (True, None)
    store.close()


def test_graph_runs_ffuf_endpoint_discovery_then_finishes(tmp_path, monkeypatch):
    """ffuf is N1 (automatic, no approval needed) -- proves the full plan ->
    guardrails -> execute -> fold-in -> replan loop wires ffuf_tool in
    exactly like whatweb/nikto already are, without a real ffuf binary.
    The fake subprocess writes a real JSON report to the real path
    ffuf_tool.run() generated, so _summarize() (not just argv construction)
    is exercised end to end, same as the rest of this file does for the
    tools it covers."""

    def fake_run_subprocess(binary, argv, timeout_seconds):
        out_path = argv[argv.index("-o") + 1]
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"results": [{"input": {"FUZZ": "users"}, "status": 200, "length": 42}]}, f)
        return ToolResult(
            tool="ffuf", template="", argv=[binary, *argv], returncode=0,
            stdout="", stderr="", timed_out=False, duration_seconds=0.01,
        )

    monkeypatch.setattr(ffuf_tool, "run_subprocess", fake_run_subprocess)

    class _StubLLMRunsFfuf:
        model = "stub-model"

        def __init__(self):
            self.calls = 0

        def decide(self, system_prompt, conversation, on_attempt=None):
            self.calls += 1
            if on_attempt:
                on_attempt(1, "{}", True, None, 1, "prompt")
            if self.calls == 1:
                return AgentDecision(
                    decision=Decision.RUN_ACTION, target_id="vampi", tool="ffuf",
                    parameters={"template": "endpoint_discovery"}, level="N1",
                    justification="map the API surface before inspecting any path",
                )
            return AgentDecision(decision=Decision.FINISH, justification="surface mapped")

    policy = load_all()
    store = Store(tmp_path / "smoke_ffuf.db")
    mission_db_id = _start(store)
    runtime = MissionRuntime(policy, store, llm=_StubLLMRunsFfuf())
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_db_id, "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    result = graph.invoke(state)

    assert result["status"] == "finished"
    executed = store.con.execute(
        "SELECT * FROM actions WHERE mission_id=? AND tool='ffuf'", (mission_db_id,)
    ).fetchall()
    assert len(executed) == 1
    assert executed[0]["status"] == "executed"
    # The summarised ffuf result (not raw ffuf JSON) reached the conversation
    # the LLM saw before it decided to finish.
    assert any(
        "ffuf" in turn["content"] and "users" in turn["content"]
        for turn in result["conversation"]
    )
    store.close()


def test_graph_does_not_crash_on_an_unsafe_http_client_path(tmp_path):
    """End-to-end regression test for a reported production crash: the LLM
    proposing an http_client 'path' with unsafe characters (an XSS-shaped
    payload in the reported traceback) used to raise an uncaught
    ParameterError all the way out of graph.invoke() -- from
    http_client_tool.build_url(), through graph.py's _execute() and
    _run_and_fold_in(), with nothing in between to catch it -- crashing the
    whole mission (and, via cli.py's uncaught main loop, the whole process)
    instead of being logged as a blocked/rejected action the LLM could
    recover from. graph.invoke() must now complete normally."""

    class _StubLLMWithUnsafePath:
        model = "stub-model"

        def __init__(self):
            self.calls = 0

        def decide(self, system_prompt, conversation, on_attempt=None):
            self.calls += 1
            if on_attempt:
                on_attempt(1, "{}", True, None, 1, "prompt")
            if self.calls == 1:
                return AgentDecision(
                    decision=Decision.RUN_ACTION, target_id="vampi", tool="http_client",
                    parameters={"template": "get", "path": "/api/vuln/<script>alert(1)</script>"},
                    level="N0", justification="probe a vulnerable-looking endpoint",
                )
            return AgentDecision(decision=Decision.FINISH, justification="done after the rejection")

    policy = load_all()
    store = Store(tmp_path / "smoke_unsafe_path.db")
    mission_db_id = _start(store)
    runtime = MissionRuntime(policy, store, llm=_StubLLMWithUnsafePath())
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_db_id, "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    result = graph.invoke(state)  # must not raise ParameterError

    assert result["status"] == "finished"
    blocked = store.con.execute(
        "SELECT * FROM actions WHERE mission_id=? AND status='blocked'", (mission_db_id,)
    ).fetchall()
    assert len(blocked) == 1
    assert blocked[0]["tool"] == "http_client"
    store.close()


def test_graph_rejects_action_against_a_different_target(tmp_path):
    """This mission run is scoped to 'vampi'; a proposal naming
    'metasploitable2' must be rejected even though that target is in scope
    globally -- it just isn't in scope *for this mission*."""

    class _StubLLMCrossTarget:
        model = "stub-model"

        def __init__(self):
            self.calls = 0

        def decide(self, system_prompt, conversation, on_attempt=None):
            self.calls += 1
            if on_attempt:
                on_attempt(1, "{}", True, None, 1, "prompt")
            if self.calls == 1:
                return AgentDecision(
                    decision=Decision.RUN_ACTION, target_id="metasploitable2", tool="whatweb",
                    parameters={"template": "fingerprint"}, level="N0",
                    justification="wrong target for this mission",
                )
            return AgentDecision(decision=Decision.FINISH, justification="done")

    policy = load_all()
    store = Store(tmp_path / "smoke3.db")
    mission_db_id = _start(store, target_id="vampi")
    runtime = MissionRuntime(policy, store, llm=_StubLLMCrossTarget())
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_db_id, "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    result = graph.invoke(state)

    assert result["status"] == "finished"
    blocked = store.con.execute(
        "SELECT * FROM actions WHERE mission_id=? AND status='blocked'", (mission_db_id,)
    ).fetchall()
    assert len(blocked) == 1
    assert blocked[0]["blocked_by"] == "G10"
    store.close()


def _stub_n2_then_finish():
    class _StubLLMWithOneN2Action:
        model = "stub-model"

        def __init__(self):
            self.calls = 0

        def decide(self, system_prompt, conversation, on_attempt=None):
            self.calls += 1
            if on_attempt:
                on_attempt(1, "{}", True, None, 1, "prompt")
            if self.calls == 1:
                return AgentDecision(
                    decision=Decision.RUN_ACTION, target_id="vampi", tool="http_client",
                    parameters={"template": "post", "path": "/users/v1/login"}, level="N0",
                    justification="an N2 action, declared N0 to prove the guardrails raise it anyway",
                )
            return AgentDecision(decision=Decision.FINISH, justification="done")

    return _StubLLMWithOneN2Action()


def test_graph_pauses_for_n2_approval_then_executes_on_approve(tmp_path):
    policy = load_all()
    store = Store(tmp_path / "smoke4.db")
    mission_db_id = _start(store)
    runtime = MissionRuntime(policy, store, llm=_stub_n2_then_finish())
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_db_id, "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    state = graph.invoke(state)

    assert state["status"] == "awaiting_approval"
    pending = state["pending_action"]
    assert pending["computed_level"] == "N2"  # raised independently of the declared N0

    state["approval_decision"] = "approved"
    state["approval_operator"] = "test-operator"
    state = graph.invoke(state)

    assert state["status"] == "finished"
    action = store.con.execute(
        "SELECT * FROM actions WHERE mission_id=? AND tool='http_client'", (mission_db_id,)
    ).fetchone()
    assert action["status"] in ("executed", "failed")  # network call to 10.77.0.10 will fail here, that's fine
    approval = store.con.execute(
        "SELECT * FROM approvals WHERE action_id=?", (action["id"],)
    ).fetchone()
    assert approval["decision"] == "approved"
    assert approval["operator"] == "test-operator"
    store.close()


def test_graph_resume_uses_a_decision_already_recorded_by_the_dashboard(tmp_path):
    """Simulates a CLI-run mission whose operator answered from the
    dashboard's Chat tab instead of this terminal (app.py's decide_approval
    fallback writes straight into the approvals row for exactly this case
    -- see cli.py's _wait_for_decision). resume_after_approval must notice
    the approval is already decided and use that decision, rather than
    calling Store.decide() again, which would hit schema.sql's
    approvals_decision_final trigger."""
    policy = load_all()
    store = Store(tmp_path / "smoke4b.db")
    mission_db_id = _start(store)
    runtime = MissionRuntime(policy, store, llm=_stub_n2_then_finish())
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_db_id, "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    state = graph.invoke(state)
    assert state["status"] == "awaiting_approval"
    approval_id = state["pending_action"]["approval_id"]

    # The dashboard decides it first, straight against the Store -- no
    # resume_event, no in-memory handle, exactly like app.py's fallback.
    store.decide(approval_id, "approved", "dashboard-operator", "approved from the chat tab")

    # The CLI's own loop still has to feed *some* answer into the state
    # (its _wait_for_decision would have read this same row back and
    # returned "approved" here); resume_after_approval must not re-decide.
    state["approval_decision"] = "approved"
    state["approval_operator"] = "cli-local-operator"  # must be ignored; the dashboard's operator wins
    state = graph.invoke(state)

    assert state["status"] == "finished"
    approval = store.con.execute(
        "SELECT * FROM approvals WHERE id=?", (approval_id,)
    ).fetchone()
    assert approval["decision"] == "approved"
    assert approval["operator"] == "dashboard-operator"
    assert approval["comment"] == "approved from the chat tab"
    store.close()


def test_graph_no_answer_counts_as_timeout_refusal(tmp_path):
    """Section 8: 'No answer means refusal.' The CLI maps a bare Enter to
    approval_decision=None, which resume_after_approval must turn into
    Store's explicit 'timeout' decision, not silently drop the action."""
    policy = load_all()
    store = Store(tmp_path / "smoke5.db")
    mission_db_id = _start(store)
    runtime = MissionRuntime(policy, store, llm=_stub_n2_then_finish())
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_db_id, "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    state = graph.invoke(state)
    assert state["status"] == "awaiting_approval"

    # No answer: approval_decision left unset/None.
    state["approval_decision"] = None
    state = graph.invoke(state)

    assert state["status"] == "finished"
    action = store.con.execute(
        "SELECT * FROM actions WHERE mission_id=? AND tool='http_client'", (mission_db_id,)
    ).fetchone()
    assert action["status"] == "refused"
    approval = store.con.execute("SELECT * FROM approvals WHERE action_id=?", (action["id"],)).fetchone()
    assert approval["decision"] == "timeout"
    store.close()


def test_graph_runs_kerberos_asrep_roast_end_to_end_and_records_a_finding(tmp_path, monkeypatch):
    """Full plan -> N2 pause -> approve -> execute -> wrap_up cycle for the
    new kerberos tool, proving graph.py's _execute dispatch and
    _preview_command branch are actually wired up correctly (not just
    importable) -- not just that kerberos_tool.py works in isolation
    (test_kerberos_tool.py already covers that)."""

    class _StubLLMAsrepThenFinish:
        model = "stub-model"

        def __init__(self):
            self.calls = 0

        def decide(self, system_prompt, conversation, on_attempt=None):
            self.calls += 1
            if on_attempt:
                on_attempt(1, "{}", True, None, 1, "prompt")
            if self.calls == 1:
                return AgentDecision(
                    decision=Decision.RUN_ACTION, target_id="goad_mini", tool="kerberos",
                    parameters={"template": "asrep_roast", "username": "jsnow"}, level="N0",
                    justification="test jsnow for AS-REP roasting",
                )
            return AgentDecision(decision=Decision.FINISH, justification="done")

    def fake_asrep_roast(arsenal, scope_target, target_host, parameters):
        return ToolResult(
            tool="kerberos", template="asrep_roast",
            argv=["sevenkingdoms.local/jsnow", "-no-pass", "-dc-ip", target_host, "-format", "hashcat"],
            returncode=0, stdout="$krb5asrep$23$jsnow@SEVENKINGDOMS.LOCAL:deadbeef...",
            stderr="", timed_out=False, duration_seconds=0.05,
        )

    monkeypatch.setattr(kerberos_tool, "run_asrep_roast", fake_asrep_roast)

    policy = load_all()
    store = Store(tmp_path / "smoke6.db")
    mission_db_id = _start(store, target_id="goad_mini")
    runtime = MissionRuntime(policy, store, llm=_StubLLMAsrepThenFinish())
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_db_id, "target_id": "goad_mini",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    state = graph.invoke(state)

    assert state["status"] == "awaiting_approval"
    pending = state["pending_action"]
    assert pending["computed_level"] == "N2"
    assert "jsnow" in pending["shown_command"]

    state["approval_decision"] = "approved"
    state["approval_operator"] = "test-operator"
    state = graph.invoke(state)

    assert state["status"] == "finished"
    action = store.con.execute(
        "SELECT * FROM actions WHERE mission_id=? AND tool='kerberos'", (mission_db_id,)
    ).fetchone()
    assert action["status"] == "executed"

    finding = store.con.execute(
        "SELECT * FROM findings WHERE mission_id=?", (mission_db_id,)
    ).fetchone()
    assert finding["category"] == "kerberos_asrep_roastable"
    assert "jsnow" in finding["title"]
    store.close()


def test_plan_honours_a_db_level_stop_request_not_just_the_in_memory_flag(tmp_path):
    """Regression test: an operator reported that clicking "stop" on the
    dashboard did not actually stop a running mission. Root cause:
    rofired/server/app.py's stop_mission() flips the in-memory
    GuardrailEngine flag only when it finds a live MissionHandle for *this*
    server process; otherwise it falls back to Store.request_stop(), which
    sets the missions.stop_requested column -- but only cli.py's own loop
    ever read that column, so for any mission actually running elsewhere
    (a second uvicorn worker, a server restarted after the mission was
    started, anything other than that exact CLI loop) the dashboard's
    "stop requested; it will stop on its next turn" response was a false
    promise: nothing ever looked at the flag it had just set, and the
    mission ran on untouched. plan() must now also stop when
    store.stop_requested() is true, with the in-memory flag left
    completely untouched (simulating exactly that cross-process case)."""
    policy = load_all()
    store = Store(tmp_path / "smoke7.db")
    mission_db_id = _start(store)
    runtime = MissionRuntime(policy, store, llm=_StubLLM())
    graph = build_graph(runtime)

    assert runtime.guardrails.emergency_stopped is False
    store.request_stop(mission_db_id)

    state = {
        "mission_db_id": mission_db_id, "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    state = graph.invoke(state)

    assert state["status"] == "stopped"
    assert state["stop_reason"] == "operator emergency stop"
    store.close()


def test_emergency_stop_triggered_mid_decision_ends_cleanly_not_as_a_crash(tmp_path):
    """Regression test / hardening: plan()'s own emergency-stop check runs
    *before* the (potentially very slow, see llm_client.py's retry/timeout
    budgets) LLM call. If the stop flag flips while that call is in
    flight, GuardrailEngine.evaluate() -- called moments later from
    guardrail_agent.validate() -- still raises EmergencyStopped the
    instant it sees the flag, but nothing used to catch it: it propagated
    out of the plan() node, through LangGraph, into runner.py's `_run()`'s
    broad `except Exception`, ending the mission as a crash (status
    "error") instead of the clean "stopped" result the same flag produces
    everywhere else. A stub LLM that flips the flag itself as a side
    effect of decide() stands in for "the operator clicked stop while this
    call was running"."""

    class _StubLLMThatTriggersStopMidCall:
        model = "stub-model"

        def __init__(self, runtime):
            self._runtime = runtime

        def decide(self, system_prompt, conversation, on_attempt=None):
            if on_attempt:
                on_attempt(1, "{}", True, None, 1, "prompt")
            # Simulates the operator's stop click landing *after* plan()'s
            # own top-of-function check already passed but *before*
            # guardrail_agent.validate() runs moments later.
            self._runtime.guardrails.trigger_emergency_stop()
            return AgentDecision(
                decision=Decision.RUN_ACTION, target_id="vampi", tool="whatweb",
                parameters={"template": "fingerprint"}, level="N0",
                justification="should never actually run",
            )

    policy = load_all()
    store = Store(tmp_path / "smoke8.db")
    mission_db_id = _start(store)
    runtime = MissionRuntime(policy, store, llm=None)
    runtime.llm = _StubLLMThatTriggersStopMidCall(runtime)
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_db_id, "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    state = graph.invoke(state)

    assert state["status"] == "stopped"
    assert state["stop_reason"] == "operator emergency stop"
    store.close()


def test_a_fast_failing_tool_tells_the_model_it_failed_not_just_its_stdout(tmp_path, monkeypatch):
    """Regression test: a real run showed nikto exit 1 after only 77ms --
    far too fast to be an actual scan, almost certainly a crash before it
    ever got to the target, with its one useful line written to stderr, not
    stdout. The very next planning step then produced a malformed decision
    ("run_action requires a tool"), entirely plausible confusion from being
    asked what to do next with no idea the previous action had even failed:
    `_run_and_fold_in` (graph.py) used to feed the model only
    "Result of your last action:\n<stdout>" -- `ExecutionRecord` dropped
    exit_code/stderr/timed_out entirely before they ever got that far, so a
    tool that failed instantly with an empty stdout and all its explanation
    in stderr looked identical, from the model's side, to one that ran fine
    and simply found nothing. The fold-in message must now say plainly that
    the action failed, with its exit code, and must include stderr."""

    def fake_run_subprocess(binary, argv, timeout_seconds):
        return ToolResult(
            tool="whatweb", template="", argv=[binary, *argv], returncode=1,
            stdout="", stderr="whatweb: connection refused", timed_out=False,
            duration_seconds=0.077,
        )

    monkeypatch.setattr(whatweb_tool, "run_subprocess", fake_run_subprocess)

    class _StubLLMRunsWhatweb:
        model = "stub-model"

        def __init__(self):
            self.calls = 0

        def decide(self, system_prompt, conversation, on_attempt=None):
            self.calls += 1
            if on_attempt:
                on_attempt(1, "{}", True, None, 1, "prompt")
            if self.calls == 1:
                return AgentDecision(
                    decision=Decision.RUN_ACTION, target_id="vampi", tool="whatweb",
                    parameters={"template": "fingerprint"}, level="N0",
                    justification="fingerprint the stack before anything else",
                )
            return AgentDecision(decision=Decision.FINISH, justification="done")

    policy = load_all()
    store = Store(tmp_path / "smoke9.db")
    mission_db_id = _start(store)
    runtime = MissionRuntime(policy, store, llm=_StubLLMRunsWhatweb())
    graph = build_graph(runtime)

    state = {
        "mission_db_id": mission_db_id, "target_id": "vampi",
        "conversation": [{"role": "user", "content": "start"}],
        "iteration": 0, "status": "running",
    }
    result = graph.invoke(state)

    assert result["status"] == "finished"
    tool_turns = [t for t in result["conversation"] if "Result of your last action" in t["content"]]
    assert len(tool_turns) == 1
    content = tool_turns[0]["content"]
    assert "FAILED" in content
    assert "exit code 1" in content
    assert "connection refused" in content
    store.close()
