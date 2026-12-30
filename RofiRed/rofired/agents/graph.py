"""The LangGraph mission state machine (ch.pdf figure 2 / section 3.4,
MissionPolicy.md section 3), wired onto the project's real mission store
(rofired/db/store.py -- an append-only, hash-chained event log with a full
action lifecycle, not the memory.py stand-in this module used before that
file was shared):

    Mission -> Reconnaissance -> Analysis -> Planning -> Guardrails
       -> (sensitive? -> human validation) -> Authorised execution
       -> Validation/memory update -> loop or Prioritisation -> Report

One mission == one target (Store.start_mission's `target_id` is singular),
matching ch.pdf section 5.1's own comparison protocol of running/timing the
agent per target. "Reconnaissance/Analysis/Planning" collapse into one
`plan` node: the Planner is asked for the single next action given the
mission transcript so far. The Guardrail agent's independent check decides
the real level; a sensitive (N2) action always suspends the graph at
`awaiting_approval` and returns control to the caller (the CLI), which
resumes it with the operator's decision via Store.decide's vocabulary
("approved"/"refused"/"modified"/"timeout").

## Agent split (3 agents instead of one)

This module used to *be* the one agent: `plan()` called the LLM directly,
validated and ran the result inline, and `prioritize_and_report()` inlined
the CVE correlation and report generation too. The logic is unchanged --
nothing here reads differently in substance -- but it's now organised as
three agents with one job each, composed on `MissionRuntime` and called
from these (still LangGraph-level) nodes rather than inlined in them:

- `PlannerAgent` (planner_agent.py) -- decides the single next
  `AgentDecision`. Never touches a target, never decides its own
  authorisation level.
- `GuardrailAgent` (guardrail_agent.py) -- validates that decision against
  scope/arsenal/policy with an independently computed level (wraps
  `guardrails.GuardrailEngine`, unchanged), and is the only agent that ever
  invokes a tool against a target and records the resulting `executions` row.
- `AnalystAgent` (analyst_agent.py) -- turns what `GuardrailAgent` already
  ran into structured signal (nmap XML, Kerberos findings, prompt-injection
  observations) and, once per mission at `wrap_up`, the final report.

See each module's own docstring for the full rationale (also written up in
README_AGENTS.md's "Agent split" note). This file stays the orchestration
layer: LangGraph node wiring and `MissionState` bookkeeping, nothing more --
every node below is now a short sequence of calls into the three agents.
"""
from __future__ import annotations

import logging

from langgraph.graph import END, START, StateGraph

from rofired.agents import config
from rofired.agents.analyst_agent import AnalystAgent
from rofired.agents.guardrail_agent import GuardrailAgent
from rofired.agents.guardrails import EmergencyStopped, GuardrailEngine
from rofired.agents.llm_client import ChatMessage, LLMContextLengthError, LLMRetryLimitReached, OllamaClient
from rofired.agents.planner_agent import PlannerAgent
from rofired.agents.policy_loader import LoadedPolicy
from rofired.agents.prompt_injection import wrap_untrusted
from rofired.agents.schemas import AgentDecision, Decision, GuardrailVerdict
from rofired.agents.state import MissionState
from rofired.agents.system_prompt import build_system_prompt
from rofired.db.store import Store

logger = logging.getLogger("rofired.graph")


class MissionRuntime:
    """Bundles everything a graph node needs that isn't pure MissionState:
    the loaded policy, the Store, the LLM client, and the three agents
    composed from them (see this module's docstring). One MissionRuntime per
    running mission (i.e. per target, see state.py).

    Each agent holds a reference to this runtime, not to its individual
    pieces, and re-reads e.g. `self.guardrails` on every call rather than
    caching it at construction time -- `rofired/server/runner.py` replaces
    `.guardrails` after construction so a dashboard-started mission's
    emergency-stop button flips the exact same flag its running graph is
    checking; caching a copy in `GuardrailAgent.__init__` would silently
    break that sharing.
    """

    def __init__(self, policy: LoadedPolicy, store: Store, llm: OllamaClient | None = None, operator: str = "operator"):
        self.policy = policy
        self.store = store
        self.llm = llm or OllamaClient()
        self.operator = operator
        self.guardrails = GuardrailEngine(policy)
        self.system_prompt = build_system_prompt(policy)

        self.planner = PlannerAgent(self)
        self.guardrail_agent = GuardrailAgent(self)
        self.analyst = AnalystAgent(self)


def build_graph(runtime: MissionRuntime):
    def _validate_or_stop(decision: AgentDecision):
        """Wraps `guardrail_agent.validate()`: an emergency stop can be
        triggered while an LLM call is still in flight -- `plan()`'s own
        check at the top of this function only sees the flag's state
        *before* that (potentially very long, see llm_client.py) call
        started. `GuardrailEngine.evaluate()` itself still raises
        `EmergencyStopped` the instant it sees the flag, win or lose that
        race, but nothing used to catch it here: it propagated out of this
        node, through LangGraph, into runner.py's `_run()`'s broad
        `except Exception`, ending the mission as a *crash* (status
        "error") instead of the clean "stopped" result the same flag
        already produces everywhere else it's checked. Converts that into
        `(None, stopped_result)` so every call site can just return
        `stopped_result` unchanged -- same "stopped"/"operator emergency
        stop" outcome regardless of which instant the stop landed in."""
        try:
            return runtime.guardrail_agent.validate(decision), None
        except EmergencyStopped:
            return None, {"status": "stopped", "stop_reason": "operator emergency stop"}

    def plan(state: MissionState) -> dict:
        mission_db_id = state["mission_db_id"]
        # Two independent ways an operator's stop request reaches this
        # check: the in-memory GuardrailEngine flag (rofired/server/runner.py's
        # MissionManager.stop() flips this directly when it finds a live
        # MissionHandle for this exact process) and the DB's own
        # `stop_requested` column (rofired/server/app.py's stop_mission()
        # falls back to Store.request_stop() whenever it does *not* find a
        # live handle -- e.g. a second uvicorn worker, a server restarted
        # since the mission was started, or any other process running this
        # mission -- and used to be read only by cli.py's own loop, so a
        # dashboard-driven mission in that situation would report "stop
        # requested; it will stop on its next turn" and then just keep
        # running forever, since nothing here ever checked that column).
        # Checking both here, in the one place every action cycle already
        # passes through (including the internal "plan" -> "plan" loop for
        # a run of auto-cleared N0/N1 actions, which never returns control
        # to runner.py's own outer while loop between them), makes the API's
        # own promise -- "obeyed immediately, at any point in the cycle",
        # MissionPolicy.md section 11 -- actually true regardless of which
        # process/handle ends up answering the stop request.
        if runtime.guardrails.emergency_stopped or runtime.store.stop_requested(mission_db_id):
            return {"status": "stopped", "stop_reason": "operator emergency stop"}

        iteration = state.get("iteration", 0) + 1
        if iteration > config.MAX_MISSION_ITERATIONS:
            return {"status": "stopped", "stop_reason": "max iterations reached", "iteration": iteration}

        conversation = [ChatMessage(t["role"], t["content"]) for t in state.get("conversation", [])]

        try:
            decision = runtime.planner.propose_next_action(mission_db_id, iteration, conversation)
        except LLMContextLengthError as exc:
            logger.error("LLM context window exceeded for mission %s: %s", mission_db_id, exc)
            runtime.store.log(
                mission_db_id,
                "llm",
                "context_limit_exceeded",
                {"error": str(exc), "configured_num_ctx": config.LLM_NUM_CTX},
            )
            return {
                "status": "stopped",
                "stop_reason": f"LLM context window exceeded: {exc}",
                "iteration": iteration,
            }
        except LLMRetryLimitReached:
            logger.error("LLM retry limit reached for mission %s", mission_db_id)
            return {"status": "stopped", "stop_reason": "LLM invalid-output retry limit reached", "iteration": iteration}

        new_turn = {"role": "assistant", "content": decision.model_dump_json()}
        conversation_out = state.get("conversation", []) + [new_turn]

        if decision.decision == Decision.FINISH:
            runtime.store.log(mission_db_id, "llm", "mission_finish_proposed", {"justification": decision.justification})
            return {"status": "finished", "conversation": conversation_out, "iteration": iteration}
        if decision.decision == Decision.STOP:
            runtime.store.log(mission_db_id, "llm", "mission_stop_proposed", {"justification": decision.justification})
            return {
                "status": "stopped", "stop_reason": decision.justification,
                "conversation": conversation_out, "iteration": iteration,
            }

        # Single-target-per-mission discipline: this mission run is scoped to
        # one target (state["target_id"], matching Store's schema); a
        # proposal naming a different target is rejected the same way an
        # out-of-scope host would be (MissionPolicy.md G10: nothing found on
        # one target is used on another -- extended here to "acted on").
        if decision.target_id and decision.target_id != state["target_id"]:
            aid = runtime.store.propose_action(
                mission_db_id, iteration, decision.tool or "unknown", decision.target_id,
                decision.parameters, decision.level or "N0", decision.justification, decision.expected_evidence,
            )
            reason = (
                f"this mission run is scoped to target {state['target_id']!r}; "
                f"{decision.target_id!r} is a different target"
            )
            runtime.store.guardrail_verdict(aid, "N3", False, rule="G10", reason=reason)
            feedback = {"role": "user", "content": f"Action rejected: {reason}. Propose something else or finish/stop."}
            return {"status": "running", "iteration": iteration, "conversation": conversation_out + [feedback]}

        aid = runtime.store.propose_action(
            mission_db_id, iteration, decision.tool or "unknown", decision.target_id,
            decision.parameters, decision.level or "N0", decision.justification, decision.expected_evidence,
        )
        guardrail, stopped = _validate_or_stop(decision)
        if stopped:
            return stopped
        store_status = runtime.store.guardrail_verdict(
            aid, guardrail.computed_level.value, guardrail.verdict != GuardrailVerdict.BLOCKED,
            rule=runtime.guardrail_agent.rule_code_for(guardrail.reason) if guardrail.verdict == GuardrailVerdict.BLOCKED else None,
            reason=guardrail.reason,
        )

        if store_status == "blocked":
            feedback = {
                "role": "user",
                "content": f"Action rejected by guardrails: {guardrail.reason}. "
                           "Do not retry it in a disguised form; propose something else or finish/stop.",
            }
            return {"status": "running", "iteration": iteration, "conversation": conversation_out + [feedback]}

        if store_status == "pending_approval":
            shown_command = runtime.guardrail_agent.preview_command(decision, guardrail)
            approval_id = runtime.store.request_approval(aid, shown_command, guardrail.reason)
            pending = {
                "decision": decision.model_dump(),
                "action_id": aid,
                "approval_id": approval_id,
                "guardrail_reason": guardrail.reason,
                "computed_level": guardrail.computed_level.value,
                "template": {"tool": guardrail.template.tool, "name": guardrail.template.name} if guardrail.template else None,
                "resolved_host": guardrail.resolved_host,
                "resolved_port": guardrail.resolved_port,
                "validated_parameters": guardrail.validated_parameters,
                "shown_command": shown_command,
            }
            return {"status": "awaiting_approval", "iteration": iteration, "conversation": conversation_out, "pending_action": pending}

        # cleared (N0/N1): run it now, no human in the loop needed.
        return _run_and_fold_in(runtime, state, decision, guardrail, aid, conversation_out, iteration)

    def resume_after_approval(state: MissionState) -> dict:
        pending = state["pending_action"]
        assert pending is not None
        decision = AgentDecision.model_validate(pending["decision"])
        iteration = state.get("iteration", 0)
        conversation = state.get("conversation", [])

        approval = state.get("approval_decision") or "timeout"  # no answer -> timeout (section 8: no answer = refusal)
        operator = state.get("approval_operator") or runtime.operator
        comment = state.get("approval_comment")
        modified = state.get("approval_modified_parameters") if approval == "modified" else None

        # A CLI-run mission's operator may have answered this from the
        # dashboard instead of this terminal (cli.py's _wait_for_decision
        # polls the shared Store for exactly that, and app.py's
        # decide_approval fallback writes the decision straight into this
        # same approvals row when there's no in-memory handle to resume).
        # If so, Store.decide() has already run once for this approval_id;
        # calling it again would hit schema.sql's approvals_decision_final
        # trigger (a hard, deliberate IntegrityError -- the audit log is
        # append-only). Use the already-recorded decision instead of
        # re-deciding it.
        already = runtime.store.get_approval(pending["approval_id"])
        if already and already.get("decision") is not None:
            approval = already["decision"]
            operator = already.get("operator") or operator
            comment = already.get("comment")
            modified = already.get("modified_parameters") if approval == "modified" else None
            new_status = {"approved": "approved", "modified": "proposed"}.get(approval, "refused")
        else:
            new_status = runtime.store.decide(pending["approval_id"], approval, operator, comment, modified)

        cleared_state = {"pending_action": None, "approval_decision": None, "approval_operator": None,
                          "approval_comment": None, "approval_modified_parameters": None}

        if new_status == "refused":
            feedback = {
                "role": "user",
                "content": "The operator refused this action (no answer also counts as refusal). "
                           "Do not re-submit it in another form; move on.",
            }
            return {**cleared_state, "status": "running", "conversation": conversation + [feedback], "iteration": iteration}

        if new_status == "proposed":  # decision == "modified": re-check guardrails on the new parameters
            decision = decision.model_copy(update={"parameters": {**decision.parameters, **(modified or {})}})
            guardrail, stopped = _validate_or_stop(decision)
            if stopped:
                return {**cleared_state, **stopped}
            store_status = runtime.store.guardrail_verdict(
                pending["action_id"], guardrail.computed_level.value, guardrail.verdict != GuardrailVerdict.BLOCKED,
                rule=runtime.guardrail_agent.rule_code_for(guardrail.reason) if guardrail.verdict == GuardrailVerdict.BLOCKED else None,
                reason=guardrail.reason,
            )
            if store_status == "blocked":
                feedback = {"role": "user", "content": f"Modified action was rejected: {guardrail.reason}"}
                return {**cleared_state, "status": "running", "conversation": conversation + [feedback], "iteration": iteration}
            if store_status == "pending_approval":
                shown_command = runtime.guardrail_agent.preview_command(decision, guardrail)
                approval_id = runtime.store.request_approval(pending["action_id"], shown_command, guardrail.reason)
                new_pending = {
                    "decision": decision.model_dump(), "action_id": pending["action_id"], "approval_id": approval_id,
                    "guardrail_reason": guardrail.reason, "computed_level": guardrail.computed_level.value,
                    "template": {"tool": guardrail.template.tool, "name": guardrail.template.name} if guardrail.template else None,
                    "resolved_host": guardrail.resolved_host, "resolved_port": guardrail.resolved_port,
                    "validated_parameters": guardrail.validated_parameters, "shown_command": shown_command,
                }
                return {**cleared_state, "status": "awaiting_approval", "iteration": iteration,
                        "conversation": conversation, "pending_action": new_pending}
            result = _run_and_fold_in(runtime, state, decision, guardrail, pending["action_id"], conversation, iteration)
            return {**cleared_state, **result}

        # approved: re-evaluate guardrails to get a fresh GuardrailResult (resolved
        # host/port/template/validated_parameters are not persisted across the pause)
        guardrail, stopped = _validate_or_stop(decision)
        if stopped:
            return {**cleared_state, **stopped}
        result = _run_and_fold_in(runtime, state, decision, guardrail, pending["action_id"], conversation, iteration)
        return {**cleared_state, **result}

    def prioritize_and_report(state: MissionState) -> dict:
        mission_db_id = state["mission_db_id"]
        report_md = runtime.analyst.finalize(mission_db_id, state["target_id"])
        return {"report_markdown": report_md}

    def route_after_plan(state: MissionState) -> str:
        status = state.get("status")
        if status == "running":
            return "plan"
        if status == "awaiting_approval":
            return "pause"
        return "wrap_up"

    def route_from_start(state: MissionState) -> str:
        # A fresh mission start has no pending_action yet; a resume call
        # (CLI/graph caller set approval_decision after an awaiting_approval
        # pause) carries the pending_action dict forward in state and must
        # re-enter at resume_after_approval, not re-plan from scratch.
        if state.get("pending_action") is not None:
            return "resume"
        return "plan"

    graph = StateGraph(MissionState)
    graph.add_node("plan", plan)
    graph.add_node("resume_after_approval", resume_after_approval)
    graph.add_node("wrap_up", prioritize_and_report)

    graph.add_conditional_edges(START, route_from_start, {"plan": "plan", "resume": "resume_after_approval"})
    graph.add_conditional_edges("plan", route_after_plan, {"plan": "plan", "pause": END, "wrap_up": "wrap_up"})
    graph.add_conditional_edges(
        "resume_after_approval", route_after_plan, {"plan": "plan", "pause": END, "wrap_up": "wrap_up"}
    )
    graph.add_edge("wrap_up", END)

    return graph.compile()


def _run_and_fold_in(runtime, state, decision, guardrail, action_id, conversation, iteration) -> dict:
    mission_db_id = state["mission_db_id"]

    record = runtime.guardrail_agent.run_and_record(action_id, decision, guardrail, mission_db_id)
    runtime.analyst.record_execution_analysis(
        mission_db_id, decision, guardrail, record.execution_id, record.stdout,
    )

    # Both stdout and stderr are untrusted tool output (section 7) -- wrap
    # them together so the model sees the whole picture in one fenced block
    # rather than only ever seeing stdout. This matters most on a failure:
    # a fast-failing tool (bad argument, connection refused, missing
    # dependency) typically writes its one useful line to stderr and little
    # or nothing to stdout, so showing stdout alone left the model with no
    # evidence anything had gone wrong at all.
    body = record.stdout
    if record.stderr:
        body = f"{body}\n--- stderr ---\n{record.stderr}" if body else record.stderr
    wrapped = wrap_untrusted(body, source=f"{decision.tool}:{decision.target_id or 'n/a'}")

    # An explicit outcome line -- exit_code/timed_out used to be dropped
    # before they ever reached this message, so "ran but produced no
    # interesting output" and "never actually ran" looked identical to the
    # model. See ExecutionRecord's docstring for the real mission this came
    # from (nikto exit 1 in 77ms, immediately followed by a malformed
    # decision from the model trying to plan its next move with no idea the
    # previous one had failed).
    if record.timed_out:
        outcome = f"TIMED OUT after {record.duration_ms / 1000:.0f}s"
    elif record.exit_code == 0:
        outcome = "succeeded (exit code 0)"
    else:
        code_str = str(record.exit_code) if record.exit_code is not None else "none -- rejected before it ran"
        outcome = f"FAILED (exit code {code_str})"

    tool_turn = {
        "role": "user",
        "content": f"Result of your last action (level {guardrail.computed_level.value}) -- {outcome}:\n{wrapped}",
    }

    return {
        "status": "running",
        "iteration": iteration,
        "conversation": conversation + [tool_turn],
    }
