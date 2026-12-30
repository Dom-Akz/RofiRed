"""Dashboard backend: start a mission on a given target, watch its live
conversation and pending N2 approvals, and browse findings/logs/results/
graphs across every mission ever recorded in the Store -- across server
restarts, since the Store (rofired/db/store.py) is the only state that
survives one; MissionManager (runner.py) only tracks *currently running*
missions in memory.

Read endpoints below open their own short-lived Store (its own sqlite3
connection) per request rather than sharing one: a sqlite3 connection
cannot cross threads, and FastAPI runs a sync `def` endpoint in a
worker-thread pool, so a fresh connection per call is both simplest and
correct. For this project's scale (a local lab database, a handful of
concurrent operators) the overhead of that is negligible.

Run it: `python -m rofired.server` (see __main__.py), or
`uvicorn rofired.server.app:app --host 0.0.0.0 --port 8000`.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from rofired.agents import config
from rofired.agents.policy_loader import load_all
from rofired.agents.schemas import TargetId
from rofired.db.store import Store
from rofired.reporting.report_generator import generate_report
from rofired.server.runner import MissionManager

DASHBOARD_DIR = Path(__file__).resolve().parents[1] / "dashboard"

app = FastAPI(title="RofiRed Dashboard")

# Loaded once at import time, same as cli.py's `run()` -- a policy edit
# needs a server restart to take effect, which also re-verifies
# integrity/policy.manifest.json via scripts/VerifyPolicy.sh at container
# start (docker/entrypoint.sh), so a stale in-memory policy never silently
# diverges from what was last verified.
Path(config.STORE_DB_PATH).parent.mkdir(parents=True, exist_ok=True)
_policy = load_all()
_manager = MissionManager(_policy)


def _store() -> Store:
    return Store(config.STORE_DB_PATH)


class StartMissionBody(BaseModel):
    target_id: str
    operator: str = "operator"


class DecideBody(BaseModel):
    decision: str  # "approved" | "refused" | "modified"
    operator: str = "operator"
    comment: Optional[str] = None
    modified_parameters: Optional[dict] = None


# --------------------------------------------------------------------------- #
# Targets / launching missions
# --------------------------------------------------------------------------- #

@app.get("/api/health")
def health():
    return {"status": "ok", "policy_version": _policy.policy.version, "policy_warnings": _policy.warnings}


@app.get("/api/targets")
def list_targets():
    out = []
    for tid in TargetId:
        try:
            t = _policy.scope.get(tid)
            out.append({
                "target_id": tid.value,
                "allowed_hosts": sorted(t.allowed_hosts),
                "allowed_ports": "all" if t.allowed_ports == "all" else sorted(t.allowed_ports),
                "request_message": t.request_message,
                "ad_domain": t.ad_domain,
                "in_scope": bool(t.allowed_hosts),
            })
        except Exception as exc:
            out.append({"target_id": tid.value, "error": str(exc), "in_scope": False})
    return out


@app.post("/api/missions")
def start_mission(body: StartMissionBody):
    try:
        mission_db_id = _manager.start(body.target_id, body.operator)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"mission_db_id": mission_db_id, "status": "running"}


# --------------------------------------------------------------------------- #
# Missions (Dashboard tab)
# --------------------------------------------------------------------------- #

@app.get("/api/missions")
def list_missions():
    store = _store()
    try:
        rows = store.list_missions()
    finally:
        store.close()
    live_by_id = {h["mission_db_id"]: h for h in _manager.list_live()}
    for r in rows:
        live = live_by_id.get(r["id"])
        r["live_status"] = live["status"] if live else None
    return rows


@app.get("/api/missions/{mission_id}")
def get_mission(mission_id: int):
    store = _store()
    try:
        row = store.get_mission(mission_id)
    finally:
        store.close()
    if row is None:
        raise HTTPException(status_code=404, detail="mission not found")
    handle = _manager.get(mission_id)
    row["live"] = handle.snapshot() if handle else None
    return row


@app.post("/api/missions/{mission_id}/stop")
def stop_mission(mission_id: int):
    ok = _manager.stop(mission_id)
    if not ok:
        # Not a mission this server process started (e.g. it's running as
        # `python -m rofired.agents.cli` instead) -- there's no in-memory
        # GuardrailEngine to flip here, so fall back to the DB flag that
        # CLI's own loop polls every turn (MissionPolicy.md section 11:
        # obeyed immediately -- "immediately" is bounded by that poll
        # interval in this fallback case, not truly instant).
        store = _store()
        try:
            ok = store.request_stop(mission_id)
        finally:
            store.close()
        if not ok:
            raise HTTPException(status_code=404, detail="mission is not currently running")
        return {"ok": True, "note": "stop requested; this mission is not tracked by this dashboard process, so it will stop on its next turn"}
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Chat / live log (events table = the hash-chained audit log)
# --------------------------------------------------------------------------- #

@app.get("/api/missions/{mission_id}/events")
def get_events(mission_id: int, after_id: int = 0, limit: int = 500):
    store = _store()
    try:
        return store.list_events(mission_id, after_id=after_id, limit=limit)
    finally:
        store.close()


@app.get("/api/missions/{mission_id}/stream")
async def stream_events(mission_id: int, after_id: int = 0):
    """Server-Sent Events tail of the mission's event log, for the Chat
    tab's "live" feel -- polls the Store every second and yields whatever
    is new, closing once the mission is no longer running in this process
    (finished/stopped/error) or isn't tracked at all (e.g. after a server
    restart: the dashboard falls back to plain polling of /events for a
    mission that's only in history, see dashboard/app.js).

    `after_id` lets the caller pick up where an earlier /events fetch left
    off, so the initial page load (a plain GET) and this live tail never
    both deliver the same rows -- see app.js's renderChat()."""
    import asyncio

    async def gen():
        last_id = after_id
        while True:
            store = _store()
            try:
                rows = store.list_events(mission_id, after_id=last_id, limit=500)
                mission_row = store.get_mission(mission_id)
            finally:
                store.close()
            for row in rows:
                last_id = max(last_id, row["id"])
                yield f"data: {json.dumps(row)}\n\n"
            handle = _manager.get(mission_id)
            if handle is not None:
                live_status = handle.snapshot()["status"]
            else:
                # Not tracked by this process (e.g. running as `python -m
                # rofired.agents.cli` instead) -- the DB's own missions.status
                # is "running" for the whole mission including while it's
                # actually paused for approval (that finer-grained state is
                # only ever in the CLI process's own memory), but it's still
                # the right signal for "keep streaming" / "mission ended".
                # The frontend re-fetches /api/missions/{id} on every 'status'
                # event regardless of this value, which is how it discovers a
                # pending approval via the approvals table fallback (app.js's
                # renderApprovalPanel) even though this says "running", not
                # "awaiting_approval".
                live_status = mission_row["status"] if mission_row else None
            yield f"event: status\ndata: {json.dumps({'status': live_status})}\n\n"
            if mission_row is None or mission_row["status"] != "running":
                break
            await asyncio.sleep(1.0)

    return StreamingResponse(gen(), media_type="text/event-stream")


# --------------------------------------------------------------------------- #
# Actions / approvals (Logs & Approval Records tabs)
# --------------------------------------------------------------------------- #

@app.get("/api/missions/{mission_id}/actions")
def get_actions(mission_id: int):
    store = _store()
    try:
        return store.list_actions(mission_id)
    finally:
        store.close()


@app.get("/api/approvals")
def list_approvals(status: Optional[str] = None, mission_id: Optional[int] = None):
    store = _store()
    try:
        return store.list_approvals(mission_id=mission_id, status=status)
    finally:
        store.close()


@app.post("/api/missions/{mission_id}/approvals/{approval_id}/decide")
def decide_approval(mission_id: int, approval_id: int, body: DecideBody):
    if body.decision not in ("approved", "refused", "modified"):
        raise HTTPException(status_code=400, detail="decision must be one of: approved, refused, modified")
    if body.decision == "modified" and body.modified_parameters is None:
        raise HTTPException(status_code=400, detail="a 'modified' decision needs modified_parameters")
    handle = _manager.get(mission_id)
    if handle is not None:
        pending = handle.snapshot()["pending"]
        if not pending or pending["approval_id"] != approval_id:
            raise HTTPException(status_code=409, detail="this is not the approval currently pending on that mission")
        ok = _manager.submit_decision(mission_id, body.decision, body.operator, body.comment, body.modified_parameters)
        if not ok:
            raise HTTPException(status_code=409, detail="mission is not currently awaiting approval")
        return {"ok": True}

    # No in-memory handle: this mission is running as `python -m
    # rofired.agents.cli` in a different OS process, not something this
    # dashboard process itself started, so there's no threading.Event to
    # resume. cli.py's run_one_target polls the shared Store for exactly
    # this instead (_wait_for_decision), so writing the decision straight
    # into the approvals row is how the dashboard answers it too --
    # Store.decide() is idempotent, so a late terminal answer afterwards is
    # harmlessly discarded rather than overwriting this one.
    store = _store()
    try:
        pending_rows = store.list_approvals(mission_id=mission_id, status="pending")
        if not any(r["id"] == approval_id for r in pending_rows):
            raise HTTPException(
                status_code=404,
                detail="mission is not currently running, or this approval is not currently pending",
            )
        store.decide(approval_id, body.decision, body.operator, body.comment, body.modified_parameters)
    finally:
        store.close()
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Findings / assets (Findings & Assets tabs)
# --------------------------------------------------------------------------- #

@app.get("/api/missions/{mission_id}/findings")
def get_mission_findings(mission_id: int):
    store = _store()
    try:
        return store.list_findings(mission_id=mission_id)
    finally:
        store.close()


@app.get("/api/findings")
def get_all_findings(severity: Optional[str] = None):
    store = _store()
    try:
        rows = store.list_findings()
    finally:
        store.close()
    if severity:
        rows = [r for r in rows if r["severity"] == severity]
    return rows


@app.get("/api/missions/{mission_id}/hosts")
def get_hosts(mission_id: int):
    store = _store()
    try:
        return store.list_hosts(mission_id)
    finally:
        store.close()


@app.get("/api/missions/{mission_id}/observations")
def get_observations(mission_id: int):
    store = _store()
    try:
        return store.list_observations(mission_id)
    finally:
        store.close()


# --------------------------------------------------------------------------- #
# Graphs (aggregate stats) / report / full JSON export
# --------------------------------------------------------------------------- #

@app.get("/api/missions/{mission_id}/stats")
def get_stats(mission_id: int):
    store = _store()
    try:
        if store.get_mission(mission_id) is None:
            raise HTTPException(status_code=404, detail="mission not found")
        return store.mission_stats(mission_id)
    finally:
        store.close()


@app.get("/api/missions/{mission_id}/report")
def get_report(mission_id: int):
    store = _store()
    try:
        row = store.get_mission(mission_id)
        if row is None:
            raise HTTPException(status_code=404, detail="mission not found")
        report_md = generate_report(_policy, store, mission_id, row["target_id"])
    finally:
        store.close()
    return {"report_markdown": report_md}


@app.get("/api/missions/{mission_id}/export.json")
def export_mission(mission_id: int):
    """A single downloadable JSON bundle of everything the Store knows
    about one mission -- the "results (json files)" view: findings,
    actions+executions, approvals, hosts/services and the full
    hash-chained event log, plus whether that chain still verifies."""
    store = _store()
    try:
        row = store.get_mission(mission_id)
        if row is None:
            raise HTTPException(status_code=404, detail="mission not found")
        chain_ok, bad_event_id = store.verify_chain(mission_id)
        bundle = {
            "mission": row,
            "actions": store.list_actions(mission_id),
            "approvals": store.list_approvals(mission_id=mission_id),
            "findings": store.list_findings(mission_id=mission_id),
            "hosts": store.list_hosts(mission_id),
            "observations": store.list_observations(mission_id),
            "llm_calls": store.list_llm_calls(mission_id),
            "events": store.list_events(mission_id, after_id=0, limit=1_000_000),
            "audit_log_integrity": {"verified": chain_ok, "first_bad_event_id": bad_event_id},
        }
    finally:
        store.close()
    return bundle


# --------------------------------------------------------------------------- #
# Static dashboard (vanilla HTML/CSS/JS, no build step). Mounted last so it
# never shadows the /api/* routes registered above.
# --------------------------------------------------------------------------- #

app.mount("/", StaticFiles(directory=str(DASHBOARD_DIR), html=True), name="dashboard")
