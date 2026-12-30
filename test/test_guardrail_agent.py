"""Unit tests for Agent 2 of 3 (GuardrailAgent): validate() + run_and_record()
+ preview_command() in isolation from the graph -- "the LLM proposes, this
agent disposes", and the only agent that ever touches a target. See
rofired/agents/guardrail_agent.py's module docstring.
"""
from rofired.agents import config
from rofired.agents.graph import MissionRuntime
from rofired.agents.guardrail_agent import GuardrailAgent
from rofired.agents.guardrails import GuardrailVerdict
from rofired.agents.policy_loader import load_all
from rofired.agents.schemas import AgentDecision, Decision
from rofired.agents.tools import credential_probe_tool, hashcat_tool, kerberos_tool, whatweb_tool
from rofired.agents.tools.base import ParameterError, ToolResult
from rofired.db.store import Store


class _StubLLM:
    model = "stub"

    def decide(self, *a, **k):  # pragma: no cover
        raise AssertionError("GuardrailAgent must not need the LLM for anything")


def _runtime(tmp_path, name="guardrail.db"):
    policy = load_all()
    store = Store(tmp_path / name)
    mission_id = store.start_mission("vampi", "start", "stub", {}, {})
    return MissionRuntime(policy, store, llm=_StubLLM()), store, mission_id


def test_validate_blocks_a_tool_that_is_not_in_the_arsenal(tmp_path):
    runtime, store, _ = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="hydra",
        parameters={"template": "bruteforce"}, level="N1",
        justification="a tool with no arsenal.json template at all",
    )

    result = runtime.guardrail_agent.validate(decision)

    assert result.verdict == GuardrailVerdict.BLOCKED
    assert result.template is None
    store.close()


def test_validate_clears_a_known_safe_action_and_resolves_its_host(tmp_path):
    runtime, store, _ = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="whatweb",
        parameters={"template": "fingerprint"}, level="N0",
        justification="fingerprint the web stack",
    )

    result = runtime.guardrail_agent.validate(decision)

    assert result.verdict != GuardrailVerdict.BLOCKED
    assert result.template is not None
    assert result.resolved_host is not None
    store.close()


def test_rule_code_for_maps_known_rejection_reasons_and_falls_back_to_none():
    assert GuardrailAgent.rule_code_for("not in the arsenal manifest") == "G05"
    assert GuardrailAgent.rule_code_for("this host resolves to zero in-scope addresses") == "G02"
    assert GuardrailAgent.rule_code_for("found on a different mission target, not this one") == "G10"
    assert GuardrailAgent.rule_code_for("some totally novel reason never mapped before") is None


def test_rule_code_for_the_graphs_own_hardcoded_cross_target_rejection():
    """graph.py's plan() node hardcodes rule='G10' for its own cross-target
    special case (the reason string it builds doesn't happen to contain the
    'different mission target' keyword above) -- see
    test_graph_smoke.py::test_graph_rejects_action_against_a_different_target
    for the end-to-end proof that path is blocked and tagged G10 either way."""
    reason = "this mission run is scoped to target 'vampi'; 'goad_mini' is a different target"
    # Not matched by any keyword -- graph.py never asks rule_code_for for
    # this specific reason, it passes the literal "G10" itself. Documented
    # here so the gap is intentional, not an oversight.
    assert GuardrailAgent.rule_code_for(reason) is None


def test_record_finding_fails_closed_when_the_cited_step_never_ran(tmp_path):
    """Shape is fine at guardrail time (no store access needed -- see
    test_guardrails.py); resolving 'evidence_step' against a real action is
    deferred to execution time, where a bogus step is a recoverable,
    logged ParameterError, never a crash (same posture as every other
    tool's own runtime parameter check)."""
    runtime, store, mission_id = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="record_finding",
        parameters={
            "evidence_step": 99, "title": "t", "confidence": "to_verify",
            "description": "citing a step that doesn't exist",
        },
        level="N0", justification="bogus evidence_step",
    )
    guardrail = runtime.guardrail_agent.validate(decision)
    assert guardrail.verdict == GuardrailVerdict.ALLOWED

    aid = store.propose_action(
        mission_id, 1, "record_finding", "vampi", decision.parameters, "N0", decision.justification, None
    )
    store.guardrail_verdict(aid, "N0", True)
    record = runtime.guardrail_agent.run_and_record(aid, decision, guardrail, mission_id)

    assert record.stdout == ""  # no finding payload was produced
    row = store.con.execute("SELECT stderr FROM executions WHERE id=?", (record.execution_id,)).fetchone()
    assert "no action at step 99" in row["stderr"]
    store.close()


def test_run_and_record_executes_the_tool_and_writes_an_execution_row(tmp_path, monkeypatch):
    def fake_run(arsenal, template_name, url, parameters):
        return ToolResult(
            tool="whatweb", template=template_name, argv=["whatweb", url],
            returncode=0, stdout="WordPress, PHP", stderr="", timed_out=False, duration_seconds=0.2,
        )
    monkeypatch.setattr(whatweb_tool, "run", fake_run)

    runtime, store, mission_id = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="whatweb",
        parameters={"template": "fingerprint"}, level="N0", justification="fingerprint it",
    )
    action_id = store.propose_action(
        mission_id, 1, "whatweb", "vampi", decision.parameters, "N0", decision.justification, None
    )
    guardrail = runtime.guardrail_agent.validate(decision)
    store.guardrail_verdict(action_id, guardrail.computed_level.value, True)

    record = runtime.guardrail_agent.run_and_record(action_id, decision, guardrail)

    assert record.stdout == "WordPress, PHP"
    row = store.con.execute("SELECT * FROM executions WHERE id=?", (record.execution_id,)).fetchone()
    assert row is not None
    assert row["exit_code"] == 0
    assert row["stdout"] == "WordPress, PHP"
    store.close()


def test_run_and_record_recovers_from_a_parameter_error_instead_of_raising(tmp_path, monkeypatch):
    """run_and_record()'s own safety net: whatever a tool's internal
    ParameterError says, it becomes a logged, failed execution row -- never
    an exception escaping into the graph (test_graph_smoke.py's
    test_graph_does_not_crash_on_an_unsafe_http_client_path is the matching
    end-to-end regression test for why this matters)."""

    def boom(*a, **k):
        raise ParameterError("deliberately broken for this test")
    monkeypatch.setattr(whatweb_tool, "run", boom)

    runtime, store, mission_id = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="whatweb",
        parameters={"template": "fingerprint"}, level="N0", justification="fingerprint it",
    )
    action_id = store.propose_action(
        mission_id, 1, "whatweb", "vampi", decision.parameters, "N0", decision.justification, None
    )
    guardrail = runtime.guardrail_agent.validate(decision)
    assert guardrail.template is not None  # must actually reach _dispatch for this test to mean anything
    store.guardrail_verdict(action_id, guardrail.computed_level.value, True)

    record = runtime.guardrail_agent.run_and_record(action_id, decision, guardrail)  # must not raise

    row = store.con.execute("SELECT * FROM executions WHERE id=?", (record.execution_id,)).fetchone()
    assert "rejected: deliberately broken for this test" in row["stderr"]
    store.close()


def test_preview_command_for_kerberoast_shows_a_placeholder_not_a_real_credential(tmp_path):
    """arsenal.json: 'kerberoast template keeps the credential it needs out
    of the LLM's hands entirely' -- there is no password in
    validated_parameters at all (only 'username' is a template parameter).
    preview_command's '***REDACTED***' is a placeholder marker shown to the
    operator for what kerberos_tool will use, not a scrub of a real secret
    that passed through this function."""
    runtime, store, _ = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="goad_mini", tool="kerberos",
        parameters={"template": "kerberoast", "username": "jsnow"}, level="N0",
        justification="kerberoast jsnow after an AS-REP hit",
    )

    guardrail = runtime.guardrail_agent.validate(decision)
    assert guardrail.template is not None
    assert guardrail.computed_level.value == "N2"

    shown = runtime.guardrail_agent.preview_command(decision, guardrail)

    assert "jsnow" in shown
    assert "REDACTED" in shown
    store.close()


# --------------------------------------------------------------------------- #
# foothold / hashcat / credential_probe / kerbrute / ldapdomaindump / sqlmap
# dispatch + preview wiring (second round of tool additions)
# --------------------------------------------------------------------------- #

def test_preview_command_for_foothold_names_the_script_and_host(tmp_path):
    runtime, store, _ = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="metasploitable2", tool="foothold",
        parameters={"template": "linpeas"}, level="N0",
        justification="enumerate local privesc vectors",
    )
    guardrail = runtime.guardrail_agent.validate(decision)
    assert guardrail.computed_level.value == "N2"

    shown = runtime.guardrail_agent.preview_command(decision, guardrail)
    assert "LinPEAS" in shown
    assert "192.168.56.111" in shown
    store.close()


def test_preview_command_for_hashcat_names_the_mode_and_cited_step(tmp_path):
    runtime, store, _ = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="goad_mini", tool="hashcat",
        parameters={"template": "crack_asrep_hash", "evidence_step": 4}, level="N0",
        justification="crack the hash captured at step 4",
    )
    guardrail = runtime.guardrail_agent.validate(decision)

    shown = runtime.guardrail_agent.preview_command(decision, guardrail)
    assert "18200" in shown
    assert "step 4" in shown
    assert "never touches any target" in shown
    store.close()


def test_preview_command_for_credential_probe_shows_the_proposed_pair_unredacted(tmp_path):
    """Unlike kerberoast's placeholder above, credential_probe's preview must
    show the LLM's own proposed username/password plainly -- the human
    approver has to judge exactly that pair, not a redacted stand-in."""
    runtime, store, _ = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="metasploitable2", tool="credential_probe",
        parameters={
            "template": "hydra", "username": "msfadmin", "password_to_test": "msfadmin",
            "service": "ssh", "evidence_step": 2,
        },
        level="N0", justification="verify a default credential observed at step 2",
    )
    guardrail = runtime.guardrail_agent.validate(decision)

    shown = runtime.guardrail_agent.preview_command(decision, guardrail)
    assert "msfadmin:msfadmin" in shown
    assert "REDACTED" not in shown
    assert "step 2" in shown
    store.close()


def test_preview_command_for_kerbrute_never_mentions_a_password(tmp_path):
    runtime, store, _ = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="goad_mini", tool="kerbrute",
        parameters={"template": "userenum"}, level="N1",
        justification="enumerate valid AD usernames",
    )
    guardrail = runtime.guardrail_agent.validate(decision)

    shown = runtime.guardrail_agent.preview_command(decision, guardrail)
    assert "192.168.56.100" in shown
    assert "no password involved" in shown
    store.close()


def test_preview_command_for_ldapdomaindump_names_an_anonymous_bind_when_unconfigured(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "AD_FOOTHOLD_USERNAME", None)
    runtime, store, _ = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="goad_mini", tool="ldapdomaindump",
        parameters={"template": "dump"}, level="N0",
        justification="enumerate the directory",
    )
    guardrail = runtime.guardrail_agent.validate(decision)

    shown = runtime.guardrail_agent.preview_command(decision, guardrail)
    assert "anonymous bind" in shown
    store.close()


def test_preview_command_for_ldapdomaindump_names_the_configured_credential(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "AD_FOOTHOLD_USERNAME", "svc_backup")
    runtime, store, _ = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="goad_mini", tool="ldapdomaindump",
        parameters={"template": "dump"}, level="N0",
        justification="enumerate the directory",
    )
    guardrail = runtime.guardrail_agent.validate(decision)

    shown = runtime.guardrail_agent.preview_command(decision, guardrail)
    assert "configured AD foothold credential" in shown
    store.close()


def test_preview_command_for_sqlmap_shows_the_full_test_url(tmp_path):
    runtime, store, _ = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="sqlmap",
        parameters={"template": "detect_get", "base_path": "users", "test_param": "id"}, level="N0",
        justification="check whether 'id' is injectable",
    )
    guardrail = runtime.guardrail_agent.validate(decision)

    shown = runtime.guardrail_agent.preview_command(decision, guardrail)
    assert "http://10.77.0.10:5000/users?id=1" in shown
    assert "--technique=BEU" in shown
    store.close()


def test_dispatch_hashcat_resolves_the_cited_kerberos_hash_and_runs_hashcat(tmp_path, monkeypatch):
    """_dispatch_hashcat must pull the real hash text out of the cited prior
    kerberos execution's own stdout (analysis.extract_kerberos_hash) and
    hand it to hashcat_tool.run -- never an LLM-typed hash string."""
    def fake_asrep(arsenal, scope_target, host, parameters):
        return ToolResult(
            tool="kerberos", template="asrep_roast", argv=["GetNPUsers.py"],
            returncode=0, stdout="$krb5asrep$23$jsnow@SEVENKINGDOMS.LOCAL:deadbeef",
            stderr="", timed_out=False, duration_seconds=0.1,
        )
    monkeypatch.setattr(kerberos_tool, "run_asrep_roast", fake_asrep)

    captured = {}

    def fake_hashcat_run(arsenal, template_name, hash_text):
        captured["template_name"] = template_name
        captured["hash_text"] = hash_text
        return ToolResult(
            tool="hashcat", template=template_name, argv=["hashcat"],
            returncode=0, stdout="hashcat -m 18200: CRACKED\n...:Summer2023!",
            stderr="", timed_out=False, duration_seconds=0.1,
        )
    monkeypatch.setattr(hashcat_tool, "run", fake_hashcat_run)

    runtime, store, mission_id = _runtime(tmp_path)

    kerberos_decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="goad_mini", tool="kerberos",
        parameters={"template": "asrep_roast", "username": "jsnow"}, level="N0",
        justification="try jsnow for AS-REP roasting",
    )
    kerberos_guardrail = runtime.guardrail_agent.validate(kerberos_decision)
    kerberos_action_id = store.propose_action(
        mission_id, 1, "kerberos", "goad_mini", kerberos_decision.parameters,
        "N0", kerberos_decision.justification, None,
    )
    store.guardrail_verdict(kerberos_action_id, kerberos_guardrail.computed_level.value, True)
    runtime.guardrail_agent.run_and_record(kerberos_action_id, kerberos_decision, kerberos_guardrail, mission_id)

    hashcat_decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="goad_mini", tool="hashcat",
        parameters={"template": "crack_asrep_hash", "evidence_step": 1}, level="N0",
        justification="crack the hash captured at step 1",
    )
    hashcat_guardrail = runtime.guardrail_agent.validate(hashcat_decision)
    assert hashcat_guardrail.verdict == GuardrailVerdict.PENDING_APPROVAL
    hashcat_action_id = store.propose_action(
        mission_id, 2, "hashcat", "goad_mini", hashcat_decision.parameters,
        "N2", hashcat_decision.justification, None,
    )
    store.guardrail_verdict(hashcat_action_id, "N2", True)
    record = runtime.guardrail_agent.run_and_record(
        hashcat_action_id, hashcat_decision, hashcat_guardrail, mission_id,
    )

    assert captured["template_name"] == "crack_asrep_hash"
    assert captured["hash_text"] == "$krb5asrep$23$jsnow@SEVENKINGDOMS.LOCAL:deadbeef"
    assert "CRACKED" in record.stdout
    store.close()


def test_dispatch_hashcat_fails_closed_when_the_cited_step_is_not_a_kerberos_action(tmp_path, monkeypatch):
    def fake_whatweb_run(arsenal, template_name, url, parameters):
        return ToolResult(
            tool="whatweb", template=template_name, argv=["whatweb"], returncode=0,
            stdout="WordPress", stderr="", timed_out=False, duration_seconds=0.1,
        )
    monkeypatch.setattr(whatweb_tool, "run", fake_whatweb_run)

    runtime, store, mission_id = _runtime(tmp_path)

    whatweb_decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="whatweb",
        parameters={"template": "fingerprint"}, level="N0", justification="fingerprint",
    )
    whatweb_guardrail = runtime.guardrail_agent.validate(whatweb_decision)
    whatweb_action_id = store.propose_action(
        mission_id, 1, "whatweb", "vampi", whatweb_decision.parameters, "N0",
        whatweb_decision.justification, None,
    )
    store.guardrail_verdict(whatweb_action_id, "N0", True)
    runtime.guardrail_agent.run_and_record(whatweb_action_id, whatweb_decision, whatweb_guardrail, mission_id)

    hashcat_decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="goad_mini", tool="hashcat",
        parameters={"template": "crack_asrep_hash", "evidence_step": 1}, level="N0",
        justification="citing a whatweb step by mistake",
    )
    hashcat_guardrail = runtime.guardrail_agent.validate(hashcat_decision)
    hashcat_action_id = store.propose_action(
        mission_id, 2, "hashcat", "goad_mini", hashcat_decision.parameters, "N2",
        hashcat_decision.justification, None,
    )
    store.guardrail_verdict(hashcat_action_id, "N2", True)
    record = runtime.guardrail_agent.run_and_record(
        hashcat_action_id, hashcat_decision, hashcat_guardrail, mission_id,
    )

    row = store.con.execute("SELECT stderr FROM executions WHERE id=?", (record.execution_id,)).fetchone()
    assert "does not contain a crackable" in row["stderr"]
    store.close()


def test_dispatch_credential_probe_fails_closed_when_the_cited_step_never_ran(tmp_path):
    """Same fail-closed posture as record_finding's own evidence_step check
    (both now share GuardrailAgent._resolve_evidence_step) -- a bogus
    citation is a recoverable, logged rejection, never a crash."""
    runtime, store, mission_id = _runtime(tmp_path)
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="metasploitable2", tool="credential_probe",
        parameters={
            "template": "hydra", "username": "msfadmin", "password_to_test": "msfadmin",
            "service": "ssh", "evidence_step": 99,
        },
        level="N0", justification="citing a step that was never run",
    )
    guardrail = runtime.guardrail_agent.validate(decision)
    action_id = store.propose_action(
        mission_id, 1, "credential_probe", "metasploitable2", decision.parameters,
        "N2", decision.justification, None,
    )
    store.guardrail_verdict(action_id, "N2", True)
    record = runtime.guardrail_agent.run_and_record(action_id, decision, guardrail, mission_id)

    row = store.con.execute("SELECT stderr FROM executions WHERE id=?", (record.execution_id,)).fetchone()
    assert "no action at step 99" in row["stderr"]
    store.close()


def test_dispatch_credential_probe_runs_hydra_once_the_cited_step_checks_out(tmp_path, monkeypatch):
    def fake_run_hydra(arsenal, scope_target, host, parameters):
        return ToolResult(
            tool="credential_probe", template="hydra", argv=["hydra", "-l", "msfadmin"],
            returncode=0, stdout="[22][ssh] host: 192.168.56.111   login: msfadmin   password: ***REDACTED***",
            stderr="", timed_out=False, duration_seconds=0.1,
        )
    monkeypatch.setattr(credential_probe_tool, "run_hydra", fake_run_hydra)

    def fake_whatweb_run(arsenal, template_name, url, parameters):
        return ToolResult(
            tool="whatweb", template=template_name, argv=["whatweb"], returncode=0,
            stdout="OpenSSH 7.2 banner observed", stderr="", timed_out=False, duration_seconds=0.1,
        )
    monkeypatch.setattr(whatweb_tool, "run", fake_whatweb_run)

    runtime, store, mission_id = _runtime(tmp_path)

    # The evidence_step citation only needs to name a real, executed prior
    # action in this mission -- _resolve_evidence_step never checks that its
    # target matches the probe's own target (judging whether the citation is
    # actually convincing is the human approver's job, see this module's own
    # docstring), so any already-covered, already-working action (vampi's
    # whatweb/fingerprint) is a fine stand-in for "a banner observed earlier".
    evidence_decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="whatweb",
        parameters={"template": "fingerprint"}, level="N0",
        justification="fingerprint the web stack",
    )
    evidence_guardrail = runtime.guardrail_agent.validate(evidence_decision)
    evidence_action_id = store.propose_action(
        mission_id, 1, "whatweb", "vampi", evidence_decision.parameters, "N0",
        evidence_decision.justification, None,
    )
    store.guardrail_verdict(evidence_action_id, "N0", True)
    runtime.guardrail_agent.run_and_record(evidence_action_id, evidence_decision, evidence_guardrail, mission_id)

    probe_decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="metasploitable2", tool="credential_probe",
        parameters={
            "template": "hydra", "username": "msfadmin", "password_to_test": "msfadmin",
            "service": "ssh", "evidence_step": 1,
        },
        level="N0", justification="verify a default credential observed at step 1",
    )
    probe_guardrail = runtime.guardrail_agent.validate(probe_decision)
    probe_action_id = store.propose_action(
        mission_id, 2, "credential_probe", "metasploitable2", probe_decision.parameters, "N2",
        probe_decision.justification, None,
    )
    store.guardrail_verdict(probe_action_id, "N2", True)
    record = runtime.guardrail_agent.run_and_record(probe_action_id, probe_decision, probe_guardrail, mission_id)

    assert "login: msfadmin" in record.stdout
    store.close()
