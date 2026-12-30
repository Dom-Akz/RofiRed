"""Tests for the read-only query methods added to rofired/db/store.py for
the dashboard (rofired/server/app.py): list_missions, get_mission,
list_actions, list_approvals, list_findings, list_hosts, list_events,
list_llm_calls and mission_stats. test/test_store.py (not touched here)
already covers the write path these all read back from.
"""
import pytest

from rofired.db.store import Store, now


@pytest.fixture
def db(tmp_path):
    s = Store(tmp_path / "queries.db")
    yield s
    s.close()


@pytest.fixture
def mission(db):
    return db.start_mission("vampi", "start the mission", "test-model", {"policy.json": "ab"}, {"nmap": "7.9"})


def _propose(db, mission_id, step=1, tool="nmap", target_id="vampi", level="N1"):
    return db.propose_action(mission_id, step, tool, target_id, {"template": "version_detection"}, level, "why", "ports")


def _execute(db, action_id, code=0, stdout="out"):
    t = now()
    return db.record_execution(action_id, ["nmap", "-sV", "10.77.0.10"], t, t, 12, code, False, stdout, "")


def test_list_missions_includes_counts(db, mission):
    aid = _propose(db, mission)
    db.guardrail_verdict(aid, "N1", True)
    eid = _execute(db, aid)
    db.add_finding(mission, "A finding", "confirmed", eid, "evidence excerpt")

    rows = db.list_missions()
    assert len(rows) == 1
    row = rows[0]
    assert row["id"] == mission
    assert row["target_id"] == "vampi"
    assert row["actions_count"] == 1
    assert row["findings_count"] == 1
    assert row["pending_approvals_count"] == 0
    assert isinstance(row["arsenal"], dict)
    assert isinstance(row["policy_hashes"], dict)


def test_get_mission_returns_none_for_unknown_id(db):
    assert db.get_mission(999) is None


def test_get_mission_decodes_json_columns(db, mission):
    row = db.get_mission(mission)
    assert row["policy_hashes"] == {"policy.json": "ab"}
    assert row["arsenal"] == {"nmap": "7.9"}


def test_list_actions_nests_executions_and_decodes_parameters(db, mission):
    aid = _propose(db, mission)
    db.guardrail_verdict(aid, "N1", True)
    _execute(db, aid, code=0, stdout="scan output")

    actions = db.list_actions(mission)
    assert len(actions) == 1
    a = actions[0]
    assert a["parameters"] == {"template": "version_detection"}
    assert len(a["executions"]) == 1
    assert a["executions"][0]["argv"] == ["nmap", "-sV", "10.77.0.10"]
    assert a["executions"][0]["stdout"] == "scan output"


def test_list_approvals_filters_by_pending_and_decided(db, mission):
    aid = _propose(db, mission, level="N2")
    db.guardrail_verdict(aid, "N2", True)
    approval_id = db.request_approval(aid, "nmap -sV 10.77.0.10", "sensitive scan")

    pending = db.list_approvals(mission_id=mission, status="pending")
    assert len(pending) == 1
    assert pending[0]["id"] == approval_id
    assert pending[0]["tool"] == "nmap"
    assert db.list_approvals(mission_id=mission, status="decided") == []

    db.decide(approval_id, "approved", "operator-x", comment="looks fine")

    decided = db.list_approvals(mission_id=mission, status="decided")
    assert len(decided) == 1
    assert decided[0]["decision"] == "approved"
    assert decided[0]["operator"] == "operator-x"
    assert db.list_approvals(mission_id=mission, status="pending") == []
    assert db.list_approvals(mission_id=mission, status="approved")[0]["id"] == approval_id


def test_list_approvals_decodes_modified_parameters(db, mission):
    aid = _propose(db, mission, level="N2")
    db.guardrail_verdict(aid, "N2", True)
    approval_id = db.request_approval(aid, "nmap -sV 10.77.0.10", "sensitive scan")
    db.decide(approval_id, "modified", "operator-x", modified_parameters={"template": "tcp_connect_scan"})

    rows = db.list_approvals(mission_id=mission)
    assert rows[0]["modified_parameters"] == {"template": "tcp_connect_scan"}


def test_list_findings_buckets_severity_from_cvss_score(db, mission):
    aid = _propose(db, mission)
    db.guardrail_verdict(aid, "N1", True)
    eid = _execute(db, aid)

    db.add_finding(mission, "Critical bug", "confirmed", eid, "ev", cvss_score=9.8, cvss_source="cve_lookup", cve_id="CVE-2024-0001", cve_execution_id=eid)
    db.add_finding(mission, "No score, confirmed", "confirmed", eid, "ev")
    db.add_finding(mission, "No score, to verify", "to_verify", eid, "ev")

    findings = {f["title"]: f for f in db.list_findings(mission_id=mission)}
    assert findings["Critical bug"]["severity"] == "critical"
    assert findings["No score, confirmed"]["severity"] == "high"
    assert findings["No score, to verify"]["severity"] == "low"


def test_list_findings_without_mission_id_returns_all(db, mission):
    aid = _propose(db, mission)
    db.guardrail_verdict(aid, "N1", True)
    eid = _execute(db, aid)
    db.add_finding(mission, "A finding", "probable", eid, "ev")

    second_mission = db.start_mission("metasploitable2", "start", "test-model", {}, {})
    aid2 = db.propose_action(second_mission, 1, "nmap", "metasploitable2", {}, "N1", "why", "ports")
    db.guardrail_verdict(aid2, "N1", True)
    eid2 = _execute(db, aid2)
    db.add_finding(second_mission, "Another finding", "probable", eid2, "ev")

    all_findings = db.list_findings()
    assert len(all_findings) == 2
    assert db.list_findings(mission_id=mission) == [f for f in all_findings if f["mission_id"] == mission]


def test_list_hosts_nests_services(db, mission):
    aid = _propose(db, mission)
    db.guardrail_verdict(aid, "N1", True)
    eid = _execute(db, aid)
    db.remember_service(mission, "10.77.0.10", 80, name="http", product="nginx", execution_id=eid)
    db.remember_service(mission, "10.77.0.10", 443, name="https", execution_id=eid)

    hosts = db.list_hosts(mission)
    assert len(hosts) == 1
    assert hosts[0]["ip"] == "10.77.0.10"
    ports = sorted(s["port"] for s in hosts[0]["services"])
    assert ports == [80, 443]


def test_list_events_supports_after_id_pagination(db, mission):
    aid = _propose(db, mission)  # generates at least one action_proposed event
    all_events = db.list_events(mission)
    assert len(all_events) >= 2  # mission_started + action_proposed
    assert all(isinstance(e["payload"], dict) for e in all_events)

    first_id = all_events[0]["id"]
    rest = db.list_events(mission, after_id=first_id)
    assert all(e["id"] > first_id for e in rest)
    assert len(rest) == len(all_events) - 1


def test_list_llm_calls(db, mission):
    db.record_llm_call(mission, 1, 1, "test-model", "prompt", '{"decision":"finish"}', True, duration_ms=5)
    db.record_llm_call(mission, 2, 1, "test-model", "prompt2", "not json", False, error="bad json", duration_ms=3)

    calls = db.list_llm_calls(mission)
    assert len(calls) == 2
    assert calls[0]["valid"] == 1
    assert calls[1]["valid"] == 0
    assert calls[1]["error"] == "bad json"


def test_mission_stats_aggregates_everything(db, mission):
    aid1 = _propose(db, mission, step=1, tool="nmap")
    db.guardrail_verdict(aid1, "N1", True)
    eid1 = _execute(db, aid1, code=0)
    db.add_finding(mission, "Finding one", "confirmed", eid1, "ev", cvss_score=9.5, cvss_source="cve_lookup", cve_id="CVE-1", cve_execution_id=eid1)

    aid2 = _propose(db, mission, step=2, tool="http_client", level="N2")
    db.guardrail_verdict(aid2, "N2", True)
    approval_id = db.request_approval(aid2, "POST ...", "state-changing")
    db.decide(approval_id, "approved", "op")
    _execute(db, aid2, code=0)

    db.record_llm_call(mission, 1, 1, "test-model", "p", "{}", True)
    db.record_llm_call(mission, 2, 1, "test-model", "p", "bad", False, error="nope")

    stats = db.mission_stats(mission)
    assert stats["actions_by_status"]["executed"] == 2
    assert stats["actions_by_level"]["N1"] == 1
    assert stats["actions_by_level"]["N2"] == 1
    assert stats["findings_by_severity"]["critical"] == 1
    assert stats["llm_calls_by_validity"]["valid"] == 1
    assert stats["llm_calls_by_validity"]["invalid"] == 1
    assert stats["approvals_by_decision"]["approved"] == 1
