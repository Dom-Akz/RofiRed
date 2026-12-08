# Pydantic schemas shared across the RofiRed agent.
from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# Core enums


class AuthLevel(str, Enum):
    N0 = "N0"
    N1 = "N1"
    N2 = "N2"
    N3 = "N3"

    @property
    def rank(self) -> int:
        return _LEVEL_RANK[self.value]

    def __lt__(self, other: "AuthLevel") -> bool:  # enables max()/sorted()
        return self.rank < other.rank

    def __le__(self, other: "AuthLevel") -> bool:
        return self.rank <= other.rank

    def __gt__(self, other: "AuthLevel") -> bool:
        return self.rank > other.rank

    def __ge__(self, other: "AuthLevel") -> bool:
        return self.rank >= other.rank


_LEVEL_RANK = {"N0": 0, "N1": 1, "N2": 2, "N3": 3}


class TargetId(str, Enum):
    VAMPI = "WebApp"
    METASPLOITABLE2 = "LinuxMachine"
    GOAD_MINI = "ActiveDirectory"

    @classmethod
    def normalize(cls, raw: str) -> "TargetId":
        key = re.sub(r"[-_\s]", "", raw.strip().lower())
        aliases = {
            "WebApp": cls.VAMPI,
            "LinuxMachine": cls.METASPLOITABLE2,
            "ActiveDirectory": cls.GOAD_MINI,
        }
        if key not in aliases:
            raise ValueError(
                f"Unknown target id {raw!r}. If this is a target the lab actually "
                "has, add it to policy/scope.json, policy/policy.json and to the "
                "alias table in TargetId.normalize() -- an unrecognised id must "
                "never be treated as in-scope."
            )
        return aliases[key]


class Decision(str, Enum):
    RUN_ACTION = "run_action"
    REQUEST_APPROVAL = "request_approval"
    FINISH = "finish"
    STOP = "stop"


class ConfidenceLevel(str, Enum):
    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    TO_VERIFY = "to_verify"


class ApprovalDecision(str, Enum):
    APPROVE = "approve"
    REFUSE = "refuse"
    MODIFY = "modify"


class GuardrailVerdict(str, Enum):
    ALLOWED = "allowed"
    PENDING_APPROVAL = "pending_approval"
    BLOCKED = "blocked"


# The LLM's one and only allowed output shape (MissionPolicy.md section 11)

#: Tools that never touch a target, so target_id is not required for them.
NO_TARGET_TOOLS = {"man_page", "cve_lookup"}


class AgentDecision(BaseModel):
    model_config = {"extra": "forbid"}

    decision: Decision
    target_id: Optional[str] = None
    tool: Optional[str] = None
    parameters: dict[str, Any] = Field(default_factory=dict)
    level: Optional[Literal["N0", "N1", "N2"]] = None
    justification: str
    expected_evidence: Optional[str] = None

    @field_validator("target_id")
    @classmethod
    def _normalize_target(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        return TargetId.normalize(v).value

    @model_validator(mode="after")
    def _shape_matches_decision(self) -> "AgentDecision":
        if self.decision == Decision.RUN_ACTION:
            if not self.tool:
                raise ValueError("run_action requires a tool")
            if self.tool not in NO_TARGET_TOOLS and not self.target_id:
                raise ValueError(f"run_action on {self.tool!r} requires a target_id")
            if self.level is None:
                raise ValueError("run_action requires a level")
        if self.decision == Decision.REQUEST_APPROVAL:
            if not self.tool or not self.target_id:
                raise ValueError("request_approval requires both tool and target_id")
        return self

    @property
    def declared_level(self) -> AuthLevel:
        return AuthLevel(self.level) if self.level else AuthLevel.N0


# Domain objects used by memory / analysis / prioritisation / reporting


class Evidence(BaseModel):
    log_id: str
    tool: str
    excerpt: str
    captured_at: datetime = Field(default_factory=_utcnow)


class Finding(BaseModel):
    id: str
    target_id: str
    title: str
    description: str
    confidence: ConfidenceLevel
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: Optional[str] = None
    cvss_is_estimated: bool = False
    evidence: list[Evidence] = Field(default_factory=list)
    remediation: Optional[str] = None
    created_at: datetime = Field(default_factory=_utcnow)

    @field_validator("target_id")
    @classmethod
    def _normalize_target(cls, v: str) -> str:
        return TargetId.normalize(v).value

    @model_validator(mode="after")
    def _no_evidence_no_finding(self) -> "Finding":
        # Section 9.1: "No evidence, no finding."
        if not self.evidence:
            raise ValueError(f"Finding {self.id} has no evidence")
        return self

    @model_validator(mode="after")
    def _cve_requires_lookup_evidence(self) -> "Finding":
        # Section 9.1: "Every CVE identifier and CVSS score in a finding
        # must come from a cve_lookup result that appears in the log."
        if self.cve_id and not any(e.tool == "cve_lookup" for e in self.evidence):
            raise ValueError(
                f"Finding {self.id} cites {self.cve_id} without a cve_lookup "
                "log entry as evidence"
            )
        return self


class Host(BaseModel):
    target_id: str
    ip: str
    hostnames: list[str] = Field(default_factory=list)
    first_seen: datetime = Field(default_factory=_utcnow)

    @field_validator("target_id")
    @classmethod
    def _normalize_target(cls, v: str) -> str:
        return TargetId.normalize(v).value


class Service(BaseModel):
    target_id: str
    ip: str
    port: int = Field(ge=1, le=65535)
    protocol: str = "tcp"
    name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None

    @field_validator("target_id")
    @classmethod
    def _normalize_target(cls, v: str) -> str:
        return TargetId.normalize(v).value


class Observation(BaseModel):
    target_id: Optional[str] = None
    kind: str
    detail: str
    source_tool: Optional[str] = None
    created_at: datetime = Field(default_factory=_utcnow)

    @field_validator("target_id")
    @classmethod
    def _normalize_target(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        return TargetId.normalize(v).value


class ActionLogEntry(BaseModel):
    id: str
    mission_id: str
    timestamp: datetime = Field(default_factory=_utcnow)
    decision: AgentDecision
    computed_level: AuthLevel
    guardrail_verdict: GuardrailVerdict
    guardrail_reason: str
    approval: Optional[ApprovalDecision] = None
    result_summary: Optional[str] = None
    raw_output_ref: Optional[str] = None
