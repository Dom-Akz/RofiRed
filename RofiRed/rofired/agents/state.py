"""The LangGraph mission state (ch.pdf figure 2 / section 3.4).

Kept as a plain TypedDict with whole-key overwrite semantics (no reducers):
every node that touches a key returns the complete new value for that key.

One mission == one target, matching rofired/db/store.py's schema
(`missions.target_id TEXT NOT NULL`, singular) and ch.pdf section 5.1's own
comparison protocol, which runs and times the agent per target rather than
across several at once. `mission_db_id` is the Store's integer primary key
(returned by `Store.start_mission`); `mission_label` is the human-readable
id used in logs/CLI (e.g. the target id).
"""
from __future__ import annotations

from typing import Any, Literal, Optional, TypedDict

MissionStatus = Literal["running", "awaiting_approval", "finished", "stopped"]


class ChatTurn(TypedDict):
    role: str  # "system" | "user" | "assistant"
    content: str


class PendingAction(TypedDict):
    decision: dict          # AgentDecision.model_dump()
    action_id: int          # Store actions.id
    approval_id: int        # Store approvals.id
    guardrail_reason: str
    computed_level: str
    template: Optional[dict]  # {"tool": ..., "name": ...}
    resolved_host: Optional[str]
    resolved_port: Optional[int]
    validated_parameters: dict
    shown_command: str


class MissionState(TypedDict, total=False):
    mission_db_id: int
    target_id: str
    conversation: list[ChatTurn]
    iteration: int       # also used as Store's "step" for actions/llm_calls
    status: MissionStatus
    stop_reason: Optional[str]
    pending_action: Optional[PendingAction]
    approval_decision: Optional[str]   # "approved" | "refused" | "modified" | "timeout"
    approval_operator: Optional[str]
    approval_comment: Optional[str]
    approval_modified_parameters: Optional[dict]
    last_error: Optional[str]
    report_markdown: Optional[str]
