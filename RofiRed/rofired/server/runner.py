"""Runs missions in background threads so the dashboard can start an agent
and answer its N2 approval prompts from a browser instead of a terminal
(contrast rofired/agents/cli.py's `input()` loop, which this mirrors step
for step -- same graph, same Store, same approval vocabulary).

One MissionManager per server process; one background thread per running
mission. Each thread opens its *own* Store (its own sqlite3 connection):
sqlite3 connections are not safe to share across threads, and this is
exactly the pattern cli.py already uses for a single mission, just done
once per concurrently-running mission here. Several missions writing to
the same database file concurrently is left to SQLite's own locking
(Store opens with a 5s busy-timeout and WAL journalling); at the scale
this project runs at (a handful of lab missions, not a production fleet)
that is sufficient and is noted as a known limitation rather than solved
with a write-queue.
"""
from __future__ import annotations

import json
import logging
import threading
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from rofired.agents import config
from rofired.agents.graph import MissionRuntime, build_graph
from rofired.agents.guardrails import GuardrailEngine
from rofired.agents.llm_client import OllamaClient
from rofired.agents.policy_loader import LoadedPolicy
from rofired.agents.schemas import TargetId
from rofired.db.store import Store

logger = logging.getLogger("rofired.server.runner")

#: Decision strings the API may hand to submit_decision(), matching
#: Store.decide()'s own vocabulary (approvals.decision's CHECK constraint)
#: plus the CLI's "emergency_stop" sentinel (never persisted as a decision
#: value itself -- see _run()'s handling below, same as cli.py's).
_VALID_DECISIONS = {"approved", "refused", "modified", "emergency_stop"}


def _policy_hashes() -> dict:
    if not config.MANIFEST_PATH.is_file():
        return {}
    manifest = json.loads(config.MANIFEST_PATH.read_text(encoding="utf-8"))
    return {f["file"]: f["hash"] for f in manifest.get("files", [])}


@dataclass
class MissionHandle:
    mission_db_id: int
    target_id: str
    operator: str
    guardrails: GuardrailEngine
    llm: Any
    thread: Optional[threading.Thread] = None
    lock: threading.Lock = field(default_factory=threading.Lock)
    resume_event: threading.Event = field(default_factory=threading.Event)
    status: str = "running"  # MissionState's status literal, plus "error"
    pending: Optional[dict] = None  # the pending_action dict while awaiting_approval
    decision_payload: Optional[dict] = None  # what the API handed in to wake the thread
    report_markdown: Optional[str] = None
    error: Optional[str] = None
    stop_reason: Optional[str] = None

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "mission_db_id": self.mission_db_id,
                "target_id": self.target_id,
                "operator": self.operator,
                "status": self.status,
                "pending": self.pending,
                "error": self.error,
                "stop_reason": self.stop_reason,
            }


class MissionManager:
    """`llm_factory` is a zero-arg callable returning a fresh LLM client,
    defaulting to OllamaClient -- overridable in tests so a mission can be
    driven end to end without a real Ollama server (see test/test_server.py,
    same approach as test/test_graph_smoke.py's stub LLMs)."""

    def __init__(self, policy: LoadedPolicy, llm_factory: Callable[[], Any] = OllamaClient):
        self.policy = policy
        self._llm_factory = llm_factory
        self._missions: dict[int, MissionHandle] = {}
        self._lock = threading.Lock()

    def list_live(self) -> list[dict]:
        with self._lock:
            handles = list(self._missions.values())
        return [h.snapshot() for h in handles]

    def get(self, mission_db_id: int) -> Optional[MissionHandle]:
        with self._lock:
            return self._missions.get(mission_db_id)

    def start(self, target_id: str, operator: str) -> int:
        target_id = TargetId.normalize(target_id).value
        scope_target = self.policy.scope.get(TargetId.normalize(target_id))
        request_message = scope_target.request_message or f"Start the penetration test on target '{target_id}'."

        bootstrap_store = Store(config.STORE_DB_PATH)
        try:
            arsenal_record = {k: v for k, v in self.policy.arsenal.raw.items() if k != "_README"}
            mission_db_id = bootstrap_store.start_mission(
                target_id, request_message, config.OLLAMA_MODEL, _policy_hashes(), arsenal_record,
            )
        finally:
            bootstrap_store.close()  # the background thread opens its own connection below

        # Built here (the calling/request thread) and handed to the mission
        # thread rather than the other way round: GuardrailEngine is pure
        # Python state derived from the policy (no file handle), so it's
        # safe to share, and keeping *this* object -- not a copy the thread
        # makes for itself -- is what lets stop() flip the same
        # emergency-stop flag the running graph is actually checking. The
        # Store (a sqlite3 connection) is the opposite: it must never be
        # touched outside the thread that opened it, so _run() opens its
        # own below rather than one being passed in here.
        guardrails = GuardrailEngine(self.policy)
        llm = self._llm_factory()
        handle = MissionHandle(
            mission_db_id=mission_db_id, target_id=target_id, operator=operator,
            guardrails=guardrails, llm=llm,
        )
        thread = threading.Thread(
            target=self._run, args=(handle, request_message), daemon=True, name=f"mission-{mission_db_id}",
        )
        handle.thread = thread
        with self._lock:
            self._missions[mission_db_id] = handle
        thread.start()
        return mission_db_id

    def submit_decision(
        self, mission_db_id: int, decision: str, operator: str,
        comment: Optional[str] = None, modified_parameters: Optional[dict] = None,
    ) -> bool:
        """Wakes a mission's thread out of its awaiting_approval pause.
        Returns False if the mission isn't currently paused for approval
        (stale UI, double-click, wrong mission id -- the caller turns that
        into an HTTP 409)."""
        if decision not in _VALID_DECISIONS:
            raise ValueError(f"unknown decision {decision!r}")
        handle = self.get(mission_db_id)
        if handle is None:
            return False
        with handle.lock:
            if handle.status != "awaiting_approval":
                return False
            handle.decision_payload = {
                "decision": decision, "operator": operator,
                "comment": comment, "modified_parameters": modified_parameters,
            }
        handle.resume_event.set()
        return True

    def stop(self, mission_db_id: int) -> bool:
        """The dashboard's emergency-stop button (MissionPolicy.md section
        11: 'obeyed immediately, at any point in the cycle'). Flips the
        guardrail flag right away regardless of current state (the next
        `plan()` call will see it and stop, same as the CLI); if the
        mission is currently paused waiting on a human, also wakes it with
        the same sentinel cli.py's own 'stop' answer uses, so the operator
        doesn't have to also answer the pending prompt first."""
        handle = self.get(mission_db_id)
        if handle is None:
            return False
        handle.guardrails.trigger_emergency_stop()
        with handle.lock:
            was_pending = handle.status == "awaiting_approval"
            if was_pending:
                handle.decision_payload = {
                    "decision": "emergency_stop", "operator": handle.operator,
                    "comment": None, "modified_parameters": None,
                }
        if was_pending:
            handle.resume_event.set()
        return True

    def _run(self, handle: MissionHandle, request_message: str) -> None:
        # The Store (and therefore its sqlite3 connection) is created here,
        # inside this thread, and never handed to or used from any other
        # thread -- see start()'s comment on why.
        store = Store(config.STORE_DB_PATH)
        runtime = MissionRuntime(self.policy, store, llm=handle.llm, operator=handle.operator)
        runtime.guardrails = handle.guardrails  # share the one the API's stop() can flip
        graph = build_graph(runtime)
        state: dict = {
            "mission_db_id": handle.mission_db_id,
            "target_id": handle.target_id,
            "conversation": [{"role": "user", "content": request_message}],
            "iteration": 0,
            "status": "running",
        }
        try:
            while True:
                state = graph.invoke(state)
                status = state.get("status")

                if status == "awaiting_approval":
                    with handle.lock:
                        handle.status = "awaiting_approval"
                        handle.pending = state["pending_action"]
                    handle.resume_event.wait()
                    handle.resume_event.clear()
                    with handle.lock:
                        payload = handle.decision_payload
                        handle.decision_payload = None

                    if payload and payload["decision"] == "emergency_stop":
                        store.end_mission(handle.mission_db_id, "emergency_stop", "operator triggered emergency stop")
                        with handle.lock:
                            handle.status = "stopped"
                            handle.stop_reason = "operator emergency stop"
                            handle.pending = None
                        return

                    state["approval_decision"] = payload["decision"] if payload else None
                    state["approval_operator"] = (payload or {}).get("operator") or handle.operator
                    state["approval_comment"] = (payload or {}).get("comment")
                    state["approval_modified_parameters"] = (payload or {}).get("modified_parameters")
                    with handle.lock:
                        handle.status = "running"
                        handle.pending = None
                    continue

                if status == "finished":
                    store.end_mission(handle.mission_db_id, "completed")
                    with handle.lock:
                        handle.status = "finished"
                        handle.report_markdown = state.get("report_markdown")
                    return

                if status == "stopped":
                    store.end_mission(handle.mission_db_id, "stopped", state.get("stop_reason"))
                    with handle.lock:
                        handle.status = "stopped"
                        handle.stop_reason = state.get("stop_reason")
                    return
        except Exception as exc:  # the thread has no other way to surface a crash
            logger.exception("mission %s crashed", handle.mission_db_id)
            try:
                store.end_mission(handle.mission_db_id, "failed", str(exc))
            except Exception:
                pass
            with handle.lock:
                handle.status = "error"
                handle.error = f"{exc}\n{traceback.format_exc()}"
        finally:
            store.close()
