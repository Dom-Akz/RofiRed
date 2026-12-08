"""
Mission -> Reconnaissance -> Analysis -> Planning -> Guardrails
   -> (sensitive? -> human validation) -> Authorised execution
   -> Validation/memory update -> loop or Prioritisation -> Report
"""

from __future__ import annotations

import logging
from typing import Optional

from langgraph.graph import END, START, StateGraph

from rofired.agents import analysis, config
from rofired.agents.guardrails import EmergencyStopped, GuardrailEngine, GuardrailResult
from rofired.agents.llm_client import ChatMessage, LLMRetryLimitReached, OllamaClient
from rofired.agents.policy_loader import LoadedPolicy
from rofired.agents.prompt_injection import scan_for_injection, wrap_untrusted
from rofired.agents.schemas import AgentDecision, Decision, GuardrailVerdict
from rofired.agents.state import MissionState
from rofired.agents.system_prompt import build_system_prompt
from rofired.agents.tools import (
    cve_lookup_tool,
    http_client_tool,
    man_page_tool,
    nikto_tool,
    nmap_tool,
    whatweb_tool,
)
from rofired.agents.tools.base import ToolResult
from rofired.db.store import Store, now as store_now

logger = logging.getLogger("rofired.graph")

# Best-effort mapping of a guardrail rejection reason onto one of
# policy.json's global_limits ids, purely to make Store's `actions.blocked_by`
# column (and the report) more scannable -- never used for any decision logic.
_RULE_CODE_KEYWORDS = [
    ("arsenal manifest", "G05"),
    ("out of scope", "G02"),
    ("resolves to zero in-scope", "G02"),
    ("credential", "G11"),
    ("malformed", "G06"),
    ("unknown parameter", "G06"),
    ("not in policy.json", "G02"),
    ("not in scope.json", "G02"),
]


def _rule_code_for(reason: str) -> Optional[str]:
    lowered = reason.lower()
    for keyword, code in _RULE_CODE_KEYWORDS:
        if keyword in lowered:
            return code
    return None


class MissionRuntime:
    def __init__(
        self,
        policy: LoadedPolicy,
        store: Store,
        llm: OllamaClient | None = None,
        operator: str = "operator",
    ):
        self.policy = policy
        self.store = store
        self.llm = llm or OllamaClient()
        self.operator = operator
        self.guardrails = GuardrailEngine(policy)
        self.system_prompt = build_system_prompt(policy)


def _preview_command(decision: AgentDecision, guardrail: GuardrailResult) -> str:
    if guardrail.template is None:
        return f"{decision.tool} {decision.parameters}"
    if decision.tool in ("nmap", "whatweb", "nikto"):
        try:
            from rofired.agents.tools.base import render_args

            target = guardrail.resolved_host or "?"
            subs = {**guardrail.validated_parameters}
            subs.setdefault("target", target)
            subs.setdefault("url", f"http://{target}")
            args = render_args(guardrail.template, subs)
            return " ".join([decision.tool, *args])
        except Exception:
            return f"{decision.tool}/{guardrail.template.name} on {guardrail.resolved_host}"
    if decision.tool == "http_client":
        method = (guardrail.template.method or "GET").upper()
        path = decision.parameters.get("path", "/")
        return (
            f"{method} http://{guardrail.resolved_host}:{guardrail.resolved_port}{path}"
        )
    return f"{decision.tool}/{guardrail.template.name}"


def _execution_fields(
    tool: str, result
) -> tuple[list[str], Optional[int], bool, str, str]:
    if isinstance(result, ToolResult):
        argv = result.argv or [tool]
        return argv, result.returncode, result.timed_out, result.stdout, result.stderr
    # cve_lookup_tool.CveResult: no process, no argv -- record it as JSON in
    # `stdout` so analysis.correlate_cve_findings can read it back structurally
    # (see that function's docstring for the convention).
    import json as _json

    argv = ["cve_lookup", result.cve_id or "(search)"]
    exit_code = 0 if result.status in ("ok", "not_found") else 1
    stdout = _json.dumps(result.to_dict())
    stderr = result.error or ""
    return argv, exit_code, False, stdout, stderr


def _execute(
    runtime: MissionRuntime, decision: AgentDecision, guardrail: GuardrailResult
):
    tool = decision.tool
    params = guardrail.validated_parameters

    if tool == "nmap":
        return nmap_tool.run(
            runtime.policy.arsenal,
            guardrail.template.name,
            guardrail.resolved_host,
            params,
        )
    if tool == "whatweb":
        url = f"http://{guardrail.resolved_host}"
        return whatweb_tool.run(
            runtime.policy.arsenal, guardrail.template.name, url, params
        )
    if tool == "nikto":
        url = f"http://{guardrail.resolved_host}"
        return nikto_tool.run(
            runtime.policy.arsenal, guardrail.template.name, url, params
        )
    if tool == "http_client":
        raw_params = {
            k: v
            for k, v in decision.parameters.items()
            if k not in ("template", "host", "port")
        }
        return http_client_tool.run(
            runtime.policy.arsenal,
            guardrail.template.name,
            guardrail.resolved_host,
            guardrail.resolved_port,
            raw_params,
        )
    if tool == "man_page":
        return man_page_tool.run(runtime.policy.arsenal, decision.parameters["tool"])
    if tool == "cve_lookup":
        key = cve_lookup_tool.cache_key(
            product=decision.parameters.get("product"),
            version=decision.parameters.get("version"),
            cve_id=decision.parameters.get("cve_id"),
        )
        cached = runtime.store.cached_cve(key)
        if cached is not None:
            payload, fetched_at = cached
            return cve_lookup_tool.CveResult.from_dict(payload, from_cache=True)
        result = cve_lookup_tool.lookup(
            product=decision.parameters.get("product"),
            version=decision.parameters.get("version"),
            cve_id=decision.parameters.get("cve_id"),
        )
        if result.status in ("ok", "not_found"):
            runtime.store.cache_cve(key, result.to_dict())
        return result
    raise RuntimeError(
        f"no executor wired up for tool {tool!r}"
    )  # guardrails should have already rejected this


def build_graph(runtime: MissionRuntime):
    def plan(state: MissionState) -> dict:
        if runtime.guardrails.emergency_stopped:
            return {"status": "stopped", "stop_reason": "operator emergency stop"}

        iteration = state.get("iteration", 0) + 1
        if iteration > config.MAX_MISSION_ITERATIONS:
            return {
                "status": "stopped",
                "stop_reason": "max iterations reached",
                "iteration": iteration,
            }

        mission_db_id = state["mission_db_id"]
        conversation = [
            ChatMessage(t["role"], t["content"]) for t in state.get("conversation", [])
        ]

        def _on_attempt(attempt, raw, valid, error, duration_ms, prompt_text):
            runtime.store.record_llm_call(
                mission_db_id,
                iteration,
                attempt,
                runtime.llm.model,
                prompt_text,
                raw,
                valid,
                error,
                duration_ms,
            )

        try:
            decision = runtime.llm.decide(
                runtime.system_prompt, conversation, on_attempt=_on_attempt
            )
        except LLMRetryLimitReached:
            logger.error("LLM retry limit reached for mission %s", mission_db_id)
            return {
                "status": "stopped",
                "stop_reason": "LLM invalid-output retry limit reached",
                "iteration": iteration,
            }

        new_turn = {"role": "assistant", "content": decision.model_dump_json()}
        conversation_out = state.get("conversation", []) + [new_turn]

        if decision.decision == Decision.FINISH:
            runtime.store.log(
                mission_db_id,
                "llm",
                "mission_finish_proposed",
                {"justification": decision.justification},
            )
            return {
                "status": "finished",
                "conversation": conversation_out,
                "iteration": iteration,
            }
        if decision.decision == Decision.STOP:
            runtime.store.log(
                mission_db_id,
                "llm",
                "mission_stop_proposed",
                {"justification": decision.justification},
            )
            return {
                "status": "stopped",
                "stop_reason": decision.justification,
                "conversation": conversation_out,
                "iteration": iteration,
            }

        if decision.target_id and decision.target_id != state["target_id"]:
            aid = runtime.store.propose_action(
                mission_db_id,
                iteration,
                decision.tool or "unknown",
                decision.target_id,
                decision.parameters,
                decision.level or "N0",
                decision.justification,
                decision.expected_evidence,
            )
            reason = (
                f"this mission run is scoped to target {state['target_id']!r}; "
                f"{decision.target_id!r} is a different target"
            )
            runtime.store.guardrail_verdict(aid, "N3", False, rule="G10", reason=reason)
            feedback = {
                "role": "user",
                "content": f"Action rejected: {reason}. Propose something else or finish/stop.",
            }
            return {
                "status": "running",
                "iteration": iteration,
                "conversation": conversation_out + [feedback],
            }

        aid = runtime.store.propose_action(
            mission_db_id,
            iteration,
            decision.tool or "unknown",
            decision.target_id,
            decision.parameters,
            decision.level or "N0",
            decision.justification,
            decision.expected_evidence,
        )
        guardrail = runtime.guardrails.evaluate(decision)
        store_status = runtime.store.guardrail_verdict(
            aid,
            guardrail.computed_level.value,
            guardrail.verdict != GuardrailVerdict.BLOCKED,
            rule=_rule_code_for(guardrail.reason)
            if guardrail.verdict == GuardrailVerdict.BLOCKED
            else None,
            reason=guardrail.reason,
        )

        if store_status == "blocked":
            feedback = {
                "role": "user",
                "content": f"Action rejected by guardrails: {guardrail.reason}. "
                "Do not retry it in a disguised form; propose something else or finish/stop.",
            }
            return {
                "status": "running",
                "iteration": iteration,
                "conversation": conversation_out + [feedback],
            }

        if store_status == "pending_approval":
            shown_command = _preview_command(decision, guardrail)
            approval_id = runtime.store.request_approval(
                aid, shown_command, guardrail.reason
            )
            pending = {
                "decision": decision.model_dump(),
                "action_id": aid,
                "approval_id": approval_id,
                "guardrail_reason": guardrail.reason,
                "computed_level": guardrail.computed_level.value,
                "template": {
                    "tool": guardrail.template.tool,
                    "name": guardrail.template.name,
                }
                if guardrail.template
                else None,
                "resolved_host": guardrail.resolved_host,
                "resolved_port": guardrail.resolved_port,
                "validated_parameters": guardrail.validated_parameters,
                "shown_command": shown_command,
            }
            return {
                "status": "awaiting_approval",
                "iteration": iteration,
                "conversation": conversation_out,
                "pending_action": pending,
            }

        # cleared (N0/N1): run it now, no human in the loop needed.
        return _run_and_fold_in(
            runtime, state, decision, guardrail, aid, conversation_out, iteration
        )

    def resume_after_approval(state: MissionState) -> dict:
        pending = state["pending_action"]
        assert pending is not None
        decision = AgentDecision.model_validate(pending["decision"])
        iteration = state.get("iteration", 0)
        conversation = state.get("conversation", [])

        approval = (
            state.get("approval_decision") or "timeout"
        )  # no answer -> timeout (section 8: no answer = refusal)
        operator = state.get("approval_operator") or runtime.operator
        comment = state.get("approval_comment")
        modified = (
            state.get("approval_modified_parameters")
            if approval == "modified"
            else None
        )

        new_status = runtime.store.decide(
            pending["approval_id"], approval, operator, comment, modified
        )

        cleared_state = {
            "pending_action": None,
            "approval_decision": None,
            "approval_operator": None,
            "approval_comment": None,
            "approval_modified_parameters": None,
        }

        if new_status == "refused":
            feedback = {
                "role": "user",
                "content": "The operator refused this action (no answer also counts as refusal). "
                "Do not re-submit it in another form; move on.",
            }
            return {
                **cleared_state,
                "status": "running",
                "conversation": conversation + [feedback],
                "iteration": iteration,
            }

        if (
            new_status == "proposed"
        ):  # decision == "modified": re-check guardrails on the new parameters
            decision = decision.model_copy(
                update={"parameters": {**decision.parameters, **(modified or {})}}
            )
            guardrail = runtime.guardrails.evaluate(decision)
            store_status = runtime.store.guardrail_verdict(
                pending["action_id"],
                guardrail.computed_level.value,
                guardrail.verdict != GuardrailVerdict.BLOCKED,
                rule=_rule_code_for(guardrail.reason)
                if guardrail.verdict == GuardrailVerdict.BLOCKED
                else None,
                reason=guardrail.reason,
            )
            if store_status == "blocked":
                feedback = {
                    "role": "user",
                    "content": f"Modified action was rejected: {guardrail.reason}",
                }
                return {
                    **cleared_state,
                    "status": "running",
                    "conversation": conversation + [feedback],
                    "iteration": iteration,
                }
            if store_status == "pending_approval":
                shown_command = _preview_command(decision, guardrail)
                approval_id = runtime.store.request_approval(
                    pending["action_id"], shown_command, guardrail.reason
                )
                new_pending = {
                    "decision": decision.model_dump(),
                    "action_id": pending["action_id"],
                    "approval_id": approval_id,
                    "guardrail_reason": guardrail.reason,
                    "computed_level": guardrail.computed_level.value,
                    "template": {
                        "tool": guardrail.template.tool,
                        "name": guardrail.template.name,
                    }
                    if guardrail.template
                    else None,
                    "resolved_host": guardrail.resolved_host,
                    "resolved_port": guardrail.resolved_port,
                    "validated_parameters": guardrail.validated_parameters,
                    "shown_command": shown_command,
                }
                return {
                    **cleared_state,
                    "status": "awaiting_approval",
                    "iteration": iteration,
                    "conversation": conversation,
                    "pending_action": new_pending,
                }
            result = _run_and_fold_in(
                runtime,
                state,
                decision,
                guardrail,
                pending["action_id"],
                conversation,
                iteration,
            )
            return {**cleared_state, **result}

        # approved: re-evaluate guardrails to get a fresh GuardrailResult (resolved
        # host/port/template/validated_parameters are not persisted across the pause)
        guardrail = runtime.guardrails.evaluate(decision)
        result = _run_and_fold_in(
            runtime,
            state,
            decision,
            guardrail,
            pending["action_id"],
            conversation,
            iteration,
        )
        return {**cleared_state, **result}

    def prioritize_and_report(state: MissionState) -> dict:
        from rofired.reporting.report_generator import generate_report

        mission_db_id = state["mission_db_id"]
        analysis.correlate_cve_findings(runtime.store, mission_db_id)
        report_md = generate_report(
            runtime.policy, runtime.store, mission_db_id, state["target_id"]
        )
        return {"report_markdown": report_md}

    def route_after_plan(state: MissionState) -> str:
        status = state.get("status")
        if status == "running":
            return "plan"
        if status == "awaiting_approval":
            return "pause"
        return "wrap_up"

    def route_from_start(state: MissionState) -> str:
        if state.get("pending_action") is not None:
            return "resume"
        return "plan"

    graph = StateGraph(MissionState)
    graph.add_node("plan", plan)
    graph.add_node("resume_after_approval", resume_after_approval)
    graph.add_node("wrap_up", prioritize_and_report)

    graph.add_conditional_edges(
        START, route_from_start, {"plan": "plan", "resume": "resume_after_approval"}
    )
    graph.add_conditional_edges(
        "plan", route_after_plan, {"plan": "plan", "pause": END, "wrap_up": "wrap_up"}
    )
    graph.add_conditional_edges(
        "resume_after_approval",
        route_after_plan,
        {"plan": "plan", "pause": END, "wrap_up": "wrap_up"},
    )
    graph.add_edge("wrap_up", END)

    return graph.compile()


def _run_and_fold_in(
    runtime, state, decision, guardrail, action_id, conversation, iteration
) -> dict:
    mission_db_id = state["mission_db_id"]
    started_at = store_now()
    result = _execute(runtime, decision, guardrail)
    ended_at = store_now()

    argv, exit_code, timed_out, stdout, stderr = _execution_fields(
        decision.tool, result
    )
    duration_ms = int(getattr(result, "duration_seconds", 0.0) * 1000)
    eid = runtime.store.record_execution(
        action_id,
        argv,
        started_at,
        ended_at,
        duration_ms,
        exit_code,
        timed_out,
        stdout,
        stderr,
    )

    scan = scan_for_injection(stdout)
    if scan.suspicious:
        runtime.store.add_observation(
            mission_db_id,
            "injection_attempt",
            f"patterns matched: {scan.matched}",
            subject=decision.tool,
            execution_id=eid,
        )

    # Section 3 "Analysis": nmap XML -> structured hosts/services.
    if decision.tool == "nmap" and decision.target_id:
        hosts, services = analysis.parse_nmap_xml(decision.target_id, stdout)
        for s in services:
            runtime.store.remember_service(
                mission_db_id,
                s.ip,
                s.port,
                proto=s.protocol,
                name=s.name,
                product=s.product,
                version=s.version,
                execution_id=eid,
                hostname=(
                    hosts[0].hostnames[0] if hosts and hosts[0].hostnames else None
                ),
            )
        if hosts and not services:
            runtime.store.add_observation(
                mission_db_id,
                "observation",
                f"host discovery found {len(hosts)} host(s) with no open ports recorded: "
                f"{', '.join(h.ip for h in hosts)}",
                subject="nmap",
                execution_id=eid,
            )

    wrapped = wrap_untrusted(
        stdout, source=f"{decision.tool}:{decision.target_id or 'n/a'}"
    )
    tool_turn = {
        "role": "user",
        "content": f"Result of your last action (level {guardrail.computed_level.value}):\n{wrapped}",
    }

    return {
        "status": "running",
        "iteration": iteration,
        "conversation": conversation + [tool_turn],
    }
