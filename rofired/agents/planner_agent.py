"""Agent 1 of 3: the Planner.

This is "3 agents instead of one" (see README_AGENTS.md's "Agent split" note):
before this round, `graph.py`'s `plan()` node called the LLM client directly
and inlined its own logging closure. That logic is unchanged in substance --
moved here verbatim, just named and bounded.

MissionPolicy.md section 3's Reconnaissance/Analysis/Planning steps collapse
into one call to this agent per turn: given the mission transcript so far, it
asks the local LLM (via `OllamaClient`, or any object with a compatible
`.decide()`/`.model`) for the single next `AgentDecision`.

What this agent is NOT responsible for, by design (ch.pdf's separation of
concerns, and MissionPolicy.md's "the LLM proposes, the guardrails dispose"):

- It never decides whether a proposed action is actually allowed, nor what
  authorisation level really governs it -- `AgentDecision.level` is only ever
  a *floor* (schemas.py), and the real answer comes from `GuardrailAgent`.
- It never touches a target, runs a tool, or writes a finding -- that's
  `GuardrailAgent` (validation + execution) and `AnalystAgent`
  (interpretation + reporting), respectively.

This narrow surface is what makes it safe to swap in a different/larger
model for planning alone without widening the part of the system that can
actually do something to a target (see the module-map note in
README_AGENTS.md on why the three agents are split this way, not per-target).
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable, Optional

from rofired.agents.llm_client import ChatMessage
from rofired.agents.schemas import AgentDecision

if TYPE_CHECKING:  # pragma: no cover - import cycle guard only
    from rofired.agents.graph import MissionRuntime


class PlannerAgent:
    """Wraps `runtime.llm` (an `OllamaClient` or test stub) with the one
    thing every caller actually needs: "given this transcript, what's the
    single next `AgentDecision`?" -- plus the audit-log bookkeeping
    (`Store.record_llm_call`) that used to be an inline closure in
    `graph.py`'s `plan()` node.

    Stateless beyond the `MissionRuntime` it was handed: safe to call once
    per planning turn, and trivially unit-testable with a stub LLM and a
    throwaway `Store` (see test/test_planner_agent.py).
    """

    def __init__(self, runtime: "MissionRuntime"):
        self.runtime = runtime

    def propose_next_action(
        self,
        mission_db_id: int,
        iteration: int,
        conversation: list[ChatMessage],
    ) -> AgentDecision:
        """Returns the LLM's proposed `AgentDecision` for this turn.

        Every attempt (successful or not -- invalid JSON, a schema
        violation, a transport timeout) is logged via
        `Store.record_llm_call` through the `on_attempt` callback, so
        `report_generator.py`'s reliability section (section 8) is read
        straight back from the audit log, not from in-memory counters.
        Raises whatever `self.runtime.llm.decide()` raises
        (`LLMContextLengthError`, `LLMRetryLimitReached`) -- the caller
        (`graph.py`'s `plan()` node) is responsible for turning those into a
        mission `stop`, not this agent.
        """

        def _on_attempt(
            attempt: int,
            raw: Optional[str],
            valid: bool,
            error: Optional[str],
            duration_ms: Optional[int],
            prompt_text: str,
        ) -> None:
            self.runtime.store.record_llm_call(
                mission_db_id, iteration, attempt, self.runtime.llm.model,
                prompt_text, raw, valid, error, duration_ms,
            )

        return self.runtime.llm.decide(
            self.runtime.system_prompt, conversation, on_attempt=_on_attempt
        )
