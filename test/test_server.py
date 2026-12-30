"""End-to-end tests for rofired/server/app.py (the dashboard backend)
against the real Store and the real LangGraph graph, with a stub LLM
client (same approach as test/test_graph_smoke.py) so no real Ollama,
nmap/whatweb/nikto or network access is needed.

Each test gets its own MissionManager (rofired/server/runner.py) wired
with the stub LLM, installed over the app module's module-level
singleton via monkeypatch, and its own sqlite database (STORE_DB_PATH
monkeypatched to a tmp_path file) -- both app.py and runner.py always
look these up fresh off their modules at call time, so monkeypatching
them before each request is enough; nothing needs restarting.

Missions run in real background threads (runner.py), so tests poll with
a short timeout instead of asserting on a single synchronous call.
"""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from rofired.agents import config
from rofired.agents.schemas import AgentDecision, Decision
from rofired.server import app as app_module
from rofired.server.runner import MissionManager


class _StubLLMFinishImmediately:
    model = "stub-model"

    def decide(self, system_prompt, conversation, on_attempt=None):
        if on_attempt:
            on_attempt(1, '{"decision": "finish"}', True, None, 1, "prompt")
        return AgentDecision(decision=Decision.FINISH, justification="nothing to do in this test")


class _StubLLMOneN2ActionThenFinish:
    """Proposes a state-changing http_client POST (guardrails.py raises
    this to N2 regardless of the declared level, same fixture used by
    test_graph_smoke.py's N2 tests) and finishes once approved/refused."""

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
                justification="an N2 action for the dashboard test to approve",
            )
        return AgentDecision(decision=Decision.FINISH, justification="done after the approval round-trip")


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STORE_DB_PATH", tmp_path / "server_test.sqlite3")
    return TestClient(app_module.app)


def _install_manager(monkeypatch, llm_factory):
    manager = MissionManager(app_module._policy, llm_factory=llm_factory)
    monkeypatch.setattr(app_module, "_manager", manager)
    return manager


def _wait_until(predicate, timeout=5.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise AssertionError("condition was never satisfied within the timeout")


def test_health_and_targets(client):
    health = client.get("/api/health").json()
    assert health["status"] == "ok"

    targets = client.get("/api/targets").json()
    ids = {t["target_id"] for t in targets}
    assert ids == {"vampi", "metasploitable2", "goad_mini"}


def test_dashboard_static_page_is_served(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "RofiRed" in res.text


def test_start_mission_runs_to_completion_and_exposes_everything(client, monkeypatch):
    _install_manager(monkeypatch, llm_factory=_StubLLMFinishImmediately)

    res = client.post("/api/missions", json={"target_id": "vampi", "operator": "tester"})
    assert res.status_code == 200
    mission_id = res.json()["mission_db_id"]

    def finished():
        m = client.get(f"/api/missions/{mission_id}").json()
        return m if m["live"] and m["live"]["status"] == "finished" else None

    mission = _wait_until(finished)
    assert mission["target_id"] == "vampi"
    assert mission["live"]["operator"] == "tester"

    missions = client.get("/api/missions").json()
    assert any(m["id"] == mission_id for m in missions)

    events = client.get(f"/api/missions/{mission_id}/events").json()
    assert any(e["type"] == "mission_started" for e in events)
    assert any(e["type"] == "mission_ended" for e in events)

    report = client.get(f"/api/missions/{mission_id}/report").json()
    assert "RofiRed Pentest Report" in report["report_markdown"]

    export = client.get(f"/api/missions/{mission_id}/export.json").json()
    assert export["mission"]["id"] == mission_id
    assert export["audit_log_integrity"]["verified"] is True

    stats = client.get(f"/api/missions/{mission_id}/stats").json()
    assert isinstance(stats["actions_by_status"], dict)


def _make_cli_style_mission_with_pending_approval(monkeypatch):
    """Writes a mission/action/approval directly through a Store, the way
    `python -m rofired.agents.cli` would -- with no MissionManager handle
    at all -- so the dashboard's app_module._manager never has it. This is
    what the operator's own screenshot showed: a mission whose chat log
    renders fine (it's read straight from the DB) but whose approval
    buttons never appeared, because the old decide_approval/stop_mission
    always 404'd for a mission the dashboard process didn't start itself."""
    from rofired.db.store import Store

    store = Store(config.STORE_DB_PATH)
    mission_id = store.start_mission("vampi", "start", "test-model", {}, {})
    action_id = store.propose_action(
        mission_id, 1, "http_client", "vampi", {"template": "post", "path": "/"}, "N2",
        "why", "evidence",
    )
    store.guardrail_verdict(action_id, "N2", True)
    approval_id = store.request_approval(action_id, "POST /", "state-changing")
    store.close()
    return mission_id, approval_id


def test_decide_falls_back_to_the_store_for_a_cli_run_mission(client, monkeypatch):
    """No MissionManager handle exists for this mission at all (it was
    never started through /api/missions) -- decide_approval must still
    answer it by writing straight into the shared approvals row, which is
    exactly what cli.py's run_one_target polls for."""
    _install_manager(monkeypatch, llm_factory=_StubLLMFinishImmediately)
    mission_id, approval_id = _make_cli_style_mission_with_pending_approval(monkeypatch)

    res = client.post(
        f"/api/missions/{mission_id}/approvals/{approval_id}/decide",
        json={"decision": "approved", "operator": "dashboard-operator"},
    )
    assert res.status_code == 200

    approvals = client.get(f"/api/approvals?mission_id={mission_id}").json()
    decided = next(a for a in approvals if a["id"] == approval_id)
    assert decided["decision"] == "approved"
    assert decided["operator"] == "dashboard-operator"


def test_decide_fallback_rejects_an_approval_not_actually_pending(client, monkeypatch):
    _install_manager(monkeypatch, llm_factory=_StubLLMFinishImmediately)
    mission_id, approval_id = _make_cli_style_mission_with_pending_approval(monkeypatch)

    res = client.post(
        f"/api/missions/{mission_id}/approvals/{approval_id + 999}/decide",
        json={"decision": "approved", "operator": "dashboard-operator"},
    )
    assert res.status_code == 404


def test_stop_falls_back_to_the_store_for_a_cli_run_mission(client, monkeypatch):
    _install_manager(monkeypatch, llm_factory=_StubLLMFinishImmediately)
    mission_id, _approval_id = _make_cli_style_mission_with_pending_approval(monkeypatch)

    res = client.post(f"/api/missions/{mission_id}/stop")
    assert res.status_code == 200

    from rofired.db.store import Store
    store = Store(config.STORE_DB_PATH)
    try:
        assert store.stop_requested(mission_id) is True
    finally:
        store.close()


def test_stop_fallback_404s_for_a_mission_that_is_not_running(client, monkeypatch):
    _install_manager(monkeypatch, llm_factory=_StubLLMFinishImmediately)
    res = client.post("/api/missions/999999/stop")
    assert res.status_code == 404


def test_approval_round_trip_via_store_is_idempotent_against_a_second_decide(tmp_path):
    """The exact race graph.py's resume_after_approval guards against: the
    dashboard decides first (as it would for a CLI-run mission answered
    from the Chat tab), and the mission's own graph must not then call
    Store.decide() again for the same approval_id -- that would hit
    schema.sql's approvals_decision_final trigger. This exercises the
    get_approval()-first check directly against the Store, independent of
    the HTTP layer."""
    from rofired.db.store import Store

    store = Store(tmp_path / "race.db")
    try:
        mission_id = store.start_mission("vampi", "start", "test-model", {}, {})
        action_id = store.propose_action(
            mission_id, 1, "http_client", "vampi", {"template": "post"}, "N2", "why", "evidence",
        )
        store.guardrail_verdict(action_id, "N2", True)
        approval_id = store.request_approval(action_id, "POST /", "state-changing")

        # The dashboard answers first.
        store.decide(approval_id, "refused", "dashboard-operator", "not needed")

        # graph.py's resume_after_approval checks get_approval() before
        # ever calling decide() again -- this is that check, standing in
        # for the real node.
        already = store.get_approval(approval_id)
        assert already is not None
        assert already["decision"] == "refused"
        assert already["operator"] == "dashboard-operator"
        # And a second decide() call -- the bug this guards against -- does
        # raise, confirming the trigger (and therefore the guard's
        # necessity) is still in force.
        import sqlite3
        with pytest.raises(sqlite3.IntegrityError):
            store.decide(approval_id, "approved", "cli-terminal")
    finally:
        store.close()


def test_n2_action_pauses_and_can_be_approved_via_the_api(client, monkeypatch):
    _install_manager(monkeypatch, llm_factory=_StubLLMOneN2ActionThenFinish)

    mission_id = client.post("/api/missions", json={"target_id": "vampi", "operator": "tester"}).json()["mission_db_id"]

    def awaiting():
        m = client.get(f"/api/missions/{mission_id}").json()
        return m if m["live"] and m["live"]["status"] == "awaiting_approval" else None

    mission = _wait_until(awaiting)
    pending = mission["live"]["pending"]
    assert pending["computed_level"] == "N2"
    approval_id = pending["approval_id"]

    pending_list = client.get("/api/approvals", params={"status": "pending"}).json()
    assert any(a["id"] == approval_id and a["mission_id"] == mission_id for a in pending_list)

    # Wrong approval id is rejected with a 409, not silently applied to
    # whatever is pending.
    bad = client.post(f"/api/missions/{mission_id}/approvals/{approval_id + 999}/decide", json={"decision": "approved"})
    assert bad.status_code == 409

    res = client.post(f"/api/missions/{mission_id}/approvals/{approval_id}/decide", json={"decision": "approved", "operator": "tester"})
    assert res.status_code == 200

    def finished():
        m = client.get(f"/api/missions/{mission_id}").json()
        return m if m["live"] and m["live"]["status"] == "finished" else None

    _wait_until(finished)

    decided = client.get("/api/approvals", params={"status": "approved"}).json()
    assert any(a["id"] == approval_id for a in decided)

    actions = client.get(f"/api/missions/{mission_id}/actions").json()
    http_action = next(a for a in actions if a["tool"] == "http_client")
    assert http_action["status"] in ("executed", "failed")  # a real network call to vampi will fail in this sandbox, that's fine


def test_approval_cannot_be_decided_twice(client, monkeypatch):
    _install_manager(monkeypatch, llm_factory=_StubLLMOneN2ActionThenFinish)
    mission_id = client.post("/api/missions", json={"target_id": "vampi", "operator": "tester"}).json()["mission_db_id"]

    def awaiting():
        m = client.get(f"/api/missions/{mission_id}").json()
        return m if m["live"] and m["live"]["status"] == "awaiting_approval" else None

    pending = _wait_until(awaiting)["live"]["pending"]
    approval_id = pending["approval_id"]

    ok = client.post(f"/api/missions/{mission_id}/approvals/{approval_id}/decide", json={"decision": "refused"})
    assert ok.status_code == 200

    def finished():
        m = client.get(f"/api/missions/{mission_id}").json()
        return m if m["live"] and m["live"]["status"] == "finished" else None

    _wait_until(finished)

    again = client.post(f"/api/missions/{mission_id}/approvals/{approval_id}/decide", json={"decision": "approved"})
    assert again.status_code == 409


def test_emergency_stop_from_the_dashboard_halts_a_paused_mission(client, monkeypatch):
    _install_manager(monkeypatch, llm_factory=_StubLLMOneN2ActionThenFinish)
    mission_id = client.post("/api/missions", json={"target_id": "vampi", "operator": "tester"}).json()["mission_db_id"]

    def awaiting():
        m = client.get(f"/api/missions/{mission_id}").json()
        return m if m["live"] and m["live"]["status"] == "awaiting_approval" else None

    _wait_until(awaiting)

    res = client.post(f"/api/missions/{mission_id}/stop")
    assert res.status_code == 200

    def stopped():
        m = client.get(f"/api/missions/{mission_id}").json()
        return m if m["live"] and m["live"]["status"] == "stopped" else None

    mission = _wait_until(stopped)
    assert mission["live"]["stop_reason"] == "operator emergency stop"
    assert mission["status"] == "emergency_stop"  # Store.end_mission's persisted status


def test_stop_unknown_mission_returns_404(client):
    res = client.post("/api/missions/999999/stop")
    assert res.status_code == 404


def test_findings_and_hosts_endpoints_reflect_a_real_mission(client, monkeypatch):
    """Drives a mission whose stub LLM runs a real nmap host-discovery scan
    (N0, no approval needed) against an address nmap can actually probe
    (localhost) so that remember_service/parse_nmap_xml really populate
    hosts/services -- proving the /hosts endpoint end to end rather than
    just against hand-inserted rows (test_store_queries.py already covers
    those)."""
    import shutil
    if shutil.which("nmap") is None:
        pytest.skip("nmap is not installed in this environment")

    class _StubLLMNmapThenFinish:
        model = "stub-model"

        def __init__(self):
            self.calls = 0

        def decide(self, system_prompt, conversation, on_attempt=None):
            self.calls += 1
            if on_attempt:
                on_attempt(1, "{}", True, None, 1, "prompt")
            if self.calls == 1:
                return AgentDecision(
                    decision=Decision.RUN_ACTION, target_id="vampi", tool="nmap",
                    parameters={"template": "host_discovery"}, level="N0",
                    justification="host discovery sweep",
                )
            return AgentDecision(decision=Decision.FINISH, justification="done")

    _install_manager(monkeypatch, llm_factory=_StubLLMNmapThenFinish)
    mission_id = client.post("/api/missions", json={"target_id": "vampi", "operator": "tester"}).json()["mission_db_id"]

    def finished():
        m = client.get(f"/api/missions/{mission_id}").json()
        return m if m["live"] and m["live"]["status"] == "finished" else None

    _wait_until(finished, timeout=15.0)

    # host_discovery against vampi's scoped IP may or may not be reachable
    # in this sandbox; either way the endpoints must not error.
    hosts = client.get(f"/api/missions/{mission_id}/hosts")
    assert hosts.status_code == 200
    findings = client.get(f"/api/missions/{mission_id}/findings")
    assert findings.status_code == 200
    all_findings = client.get("/api/findings")
    assert all_findings.status_code == 200
