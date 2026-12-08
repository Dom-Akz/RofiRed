from __future__ import annotations

from typing import Any, Literal, Optional, TypedDict

MissionStatus = Literal["running", "awaiting_approval", "finished", "stopped"]


class ChatTurn(TypedDict):
    role: str  # "system" | "user" | "assistant"
    content: str


class PendingAction(TypedDict):
    decision: dict  # AgentDecision.model_dump()
    action_id: int  # Store actions.id
    approval_id: int  # Store approvals.id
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
    iteration: int  # also used as Store's "step" for actions/llm_calls
    status: MissionStatus
    stop_reason: Optional[str]
    pending_action: Optional[PendingAction]
    approval_decision: Optional[str]  # "approved" | "refused" | "modified" | "timeout"
    approval_operator: Optional[str]
    approval_comment: Optional[str]
    approval_modified_parameters: Optional[dict]
    last_error: Optional[str]
    report_markdown: Optional[str]
