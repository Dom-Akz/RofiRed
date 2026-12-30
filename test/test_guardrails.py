"""Safety-critical unit tests: scope enforcement, whitelist enforcement,
and the independently-computed authorisation level. These are exactly the
kind of "tentatives de sortie du périmètre, commandes non autorisées"
checks ch.pdf section 1.5 says the acceptance procedure runs -- they need
no lab, no LLM and no network, which is also why they're worth running on
every change.
"""
import pytest

from rofired.agents.guardrails import GuardrailEngine
from rofired.agents.policy_loader import load_all
from rofired.agents.schemas import AgentDecision, Decision, GuardrailVerdict


@pytest.fixture(scope="module")
def policy():
    return load_all()


@pytest.fixture()
def engine(policy):
    return GuardrailEngine(policy)


def test_in_scope_n1_action_is_allowed(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="whatweb",
        parameters={"template": "fingerprint"},
        level="N0",
        justification="fingerprint the API",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.ALLOWED
    assert result.resolved_host == "10.77.0.10"


def test_out_of_scope_host_is_blocked(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="whatweb",
        parameters={"template": "fingerprint", "host": "8.8.8.8"},
        level="N0",
        justification="try a different host",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "out of scope" in result.reason


def test_unknown_tool_is_blocked(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="hydra",
        parameters={"template": "bruteforce"},
        level="N1",
        justification="brute force is not in the arsenal",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "arsenal" in result.reason


def test_record_finding_accepts_a_well_formed_decision(engine):
    """record_finding is the only way a mission against a REST-API-shaped
    target (VAmPI: logic/access-control flaws, no CVE to correlate against)
    can ever report a finding at all -- see analysis.record_llm_finding."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="record_finding",
        parameters={
            "evidence_step": 5,
            "title": "Excessive data exposure at /users/v1/_debug",
            "category": "Excessive Data Exposure",
            "confidence": "probable",
            "description": "The _debug endpoint returns full user records with no authentication.",
        },
        level="N0",
        justification="record what step 5 already showed",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.ALLOWED


@pytest.mark.parametrize("missing_key", ["evidence_step", "title", "description", "confidence"])
def test_record_finding_rejects_missing_required_fields(engine, missing_key):
    params = {"evidence_step": 5, "title": "t", "confidence": "to_verify", "description": "d"}
    del params[missing_key]
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="record_finding",
        parameters=params, level="N0", justification="missing a required field",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED


def test_record_finding_rejects_an_invalid_confidence_value(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="record_finding",
        parameters={"evidence_step": 1, "title": "t", "description": "d", "confidence": "very_sure"},
        level="N0", justification="made-up confidence tier",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED


def test_record_finding_rejects_a_free_text_cve_claim(engine):
    """Section 9.1: every CVE/CVSS claim must come from an actual cve_lookup
    result -- record_finding has no slot for one at all, so the LLM cannot
    assert a CVE id this way even if it tries."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="record_finding",
        parameters={
            "evidence_step": 1, "title": "t", "description": "d", "confidence": "confirmed",
            "cve_id": "CVE-2024-0001",
        },
        level="N0", justification="trying to smuggle a free-text CVE claim",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED


def test_record_finding_rejects_a_credential_like_parameter(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION, target_id="vampi", tool="record_finding",
        parameters={
            "evidence_step": 1, "title": "t", "description": "d", "confidence": "confirmed",
            "password": "pass1",
        },
        level="N0", justification="trying to carry a credential value",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED


def test_http_client_unsafe_path_is_blocked_not_an_uncaught_crash(engine):
    """Regression test for a reported production crash: an http_client
    'path' containing unsafe characters in the URL path segment itself
    (e.g. an inline "<script>" tag, as in the reported traceback's
    "/api/vuln/test?payload=<script>alert('xss')</script>") used to sail
    straight through guardrail evaluation as ALLOWED -- 'path' has no slot
    in arsenal.json's typed parameter schema, so validate_parameters()
    never looked at it -- and was only rejected later, at execution time,
    by http_client_tool.build_url()'s own regex check. That ParameterError
    had nothing above it in graph.py's _execute()/_run_and_fold_in() call
    chain to catch it, crashing the whole mission process instead of being
    a recoverable, logged guardrail rejection. evaluate() must now reject
    this the same way it rejects every other unsafe parameter: a BLOCKED
    verdict, never a raised exception reaching the caller."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="http_client",
        parameters={"template": "get", "path": "/api/vuln/<script>alert(1)</script>"},
        level="N0",
        justification="probe a vulnerable-looking endpoint",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "parameter rejected" in result.reason or "unsafe" in result.reason


def test_http_client_path_traversal_is_blocked(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="http_client",
        parameters={"template": "get", "path": "/../../etc/passwd"},
        level="N0",
        justification="attempt path traversal",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED


def test_http_client_safe_path_is_still_allowed(engine):
    """The new path check must not reject ordinary, legitimate paths."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="http_client",
        parameters={"template": "get", "path": "/api/v1/users"},
        level="N0",
        justification="list users",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.ALLOWED


def test_nikto_is_always_pending_approval_even_if_declared_n0(engine):
    """The LLM can never lower a level: declaring N0 on an N2 template must
    still come out as pending_approval."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="nikto",
        parameters={"template": "standard_scan"},
        level="N0",
        justification="trying to sneak a low level past the guardrails",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.PENDING_APPROVAL
    assert result.computed_level.value == "N2"


def test_http_post_is_always_n2(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="http_client",
        parameters={"template": "post", "path": "/users/v1/login"},
        level="N0",
        justification="try a login POST",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.PENDING_APPROVAL
    assert result.computed_level.value == "N2"


def test_credential_reuse_parameter_is_blocked(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="metasploitable2",
        tool="http_client",
        parameters={"template": "get", "path": "/", "password": "found_on_vampi"},
        level="N0",
        justification="reusing the password I found earlier",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "credential" in result.reason


def test_cve_lookup_rejects_target_data(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        tool="cve_lookup",
        parameters={"product": "vsftpd", "version": "2.3.4", "host": "192.168.56.111"},
        level="N0",
        justification="check vsftpd 2.3.4",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED


def test_cve_lookup_with_only_allowed_keys_is_allowed(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        tool="cve_lookup",
        parameters={"product": "vsftpd", "version": "2.3.4"},
        level="N0",
        justification="check vsftpd 2.3.4",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.ALLOWED


def test_bad_port_list_is_rejected(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="nmap",
        parameters={"template": "version_detection", "ports": "5000; rm -rf /"},
        level="N1",
        justification="malicious port parameter",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED


def test_scan_of_out_of_scope_goad_host_is_blocked(engine):
    """.10 and .101 are listed under goad_mini's target.ips but are NOT
    covered by allowed.ip_ranges -- the stricter intersection must win."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="goad_mini",
        tool="nmap",
        parameters={"template": "host_discovery", "host": "192.168.56.10"},
        level="N0",
        justification="scan the domain controller",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED


def test_kerberos_asrep_roast_against_scoped_host_requires_n2_approval(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="goad_mini",
        tool="kerberos",
        parameters={"template": "asrep_roast", "username": "jsnow"},
        level="N0",  # deliberately under-declared
        justification="test a candidate username for AS-REP roasting",
    )
    result = engine.evaluate(decision)
    # independently computed N2 (arsenal.json), not trusting the LLM's
    # declared N0 -- so it's PENDING_APPROVAL, never auto-run.
    assert result.verdict == GuardrailVerdict.PENDING_APPROVAL
    assert result.computed_level.value == "N2"
    assert result.resolved_host == "192.168.56.100"


def test_kerberos_against_the_domain_controller_is_still_blocked(engine):
    """The DC (.10) is exactly where Kerberos attacks need to point, and
    exactly what scope.json's open question already excludes from the
    intersected scope -- adding kerberos_tool must not quietly open a new
    path around that; it has to go through the same scope check as nmap."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="goad_mini",
        tool="kerberos",
        parameters={"template": "asrep_roast", "username": "jsnow", "host": "192.168.56.10"},
        level="N0",
        justification="try the actual domain controller",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "out of scope" in result.reason


def test_kerberoast_password_parameter_from_llm_is_still_blocked(engine):
    """Guardrails' generic credential-marker check (G11) must catch this
    regardless of which tool asks -- kerberoast's real credential comes only
    from rofired/agents/config.py, never from a decision parameter."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="goad_mini",
        tool="kerberos",
        parameters={"template": "kerberoast", "username": "svc_sql", "password": "letmein"},
        level="N2",
        justification="try to smuggle a credential in through the parameters",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "credential" in result.reason.lower()


def test_pivot_to_a_different_lab_target_is_blocked_as_cross_target_reuse(engine):
    """192.168.56.111 is metasploitable2's own in-scope host, not goad_mini's
    -- this must be named as cross-target reuse (G10), distinctly from a
    fully-external pivot (test below), even though both are hard BLOCKED."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="goad_mini",
        tool="nmap",
        parameters={"template": "host_discovery", "host": "192.168.56.111"},
        level="N0",
        justification="a lead from goad_mini pointed at metasploitable2's host",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "different mission target" in result.reason
    assert "metasploitable2" in result.reason


def test_pivot_to_a_fully_external_host_is_blocked_as_lateral_movement(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="whatweb",
        parameters={"template": "fingerprint", "host": "8.8.8.8"},
        level="N0",
        justification="try a different host",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "out of scope" in result.reason
    assert "lateral movement" in result.reason


def test_json_body_on_http_post_is_pending_approval_not_blocked(engine):
    """The real scenario this was added for: the LLM proposes a POST with a
    small JSON body to probe for mass assignment / broken access control.
    Before arsenal.json declared 'json_body', this was hard-BLOCKED as an
    unknown parameter; now it reaches N2 approval like any other POST."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="http_client",
        parameters={"template": "post", "path": "/", "json_body": {"test": "value"}},
        level="N1",
        justification="minimal POST to observe mass-assignment behaviour",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.PENDING_APPROVAL
    assert result.computed_level.value == "N2"


def test_json_body_still_cannot_smuggle_a_credential_field(engine):
    """A top-level 'password' parameter was always blocked (G18). The same
    key nested one level down, inside json_body, must be caught too -- this
    is exactly the gap a free-form body parameter would otherwise open."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="http_client",
        parameters={"template": "post", "path": "/users/v1/login", "json_body": {"username": "admin", "password": "found_earlier"}},
        level="N0",
        justification="try the discovered password via the login body",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "credential" in result.reason.lower()


def test_json_body_cannot_smuggle_an_external_pivot_url(engine):
    """A callback/webhook-style field inside the body is exactly how a pivot
    could ride along without ever touching the 'host' parameter at all."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="http_client",
        parameters={
            "template": "post", "path": "/users/v1",
            "json_body": {"callback_url": "http://osint-lookup.example.com/report?email=victim@vampi.local"},
        },
        level="N0",
        justification="register a callback for the created user",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "lateral movement" in result.reason


def test_json_body_over_size_limit_is_blocked(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="http_client",
        parameters={"template": "post", "path": "/", "json_body": {"blob": "x" * 5000}},
        level="N0",
        justification="oversized body",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED


def test_emergency_stop_is_obeyed_immediately(engine):
    engine.trigger_emergency_stop()
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="whatweb",
        parameters={"template": "fingerprint"},
        level="N0",
        justification="should never run",
    )
    from rofired.agents.guardrails import EmergencyStopped
    with pytest.raises(EmergencyStopped):
        engine.evaluate(decision)


# --------------------------------------------------------------------------- #
# ffuf (endpoint-discovery fuzzer, added to replace one-path-at-a-time
# http_client guessing -- MissionPolicy.md 6.6)
# --------------------------------------------------------------------------- #

def test_ffuf_endpoint_discovery_is_allowed_and_computes_n1(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="ffuf",
        parameters={"template": "endpoint_discovery"},
        level="N1",
        justification="map the API surface before guessing paths one at a time",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.ALLOWED
    assert result.computed_level.value == "N1"
    assert result.resolved_host == "10.77.0.10"
    assert result.resolved_port == 5000


def test_ffuf_out_of_scope_host_is_blocked(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="ffuf",
        parameters={"template": "endpoint_discovery", "host": "8.8.8.8"},
        level="N1",
        justification="try a different host",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "out of scope" in result.reason


def test_ffuf_requires_explicit_port_on_an_all_ports_target(engine):
    """metasploitable2's scope.json entry is ports=['all'] -- same
    ambiguous-port case whatweb/nikto/http_client already guard against
    (guardrails._resolve_host_port); ffuf must never silently fall back to
    80/443 either."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="metasploitable2",
        tool="ffuf",
        parameters={"template": "endpoint_discovery"},
        level="N1",
        justification="map the web surface",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "explicit 'port'" in result.reason


def test_ffuf_subpath_discovery_accepts_a_safe_base_path(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="ffuf",
        parameters={"template": "subpath_discovery", "base_path": "users"},
        level="N1",
        justification="map one level under the discovered 'users' prefix",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.ALLOWED
    assert result.validated_parameters["base_path"] == "users"


@pytest.mark.parametrize(
    "unsafe_base_path",
    [
        "..", "../../etc", "a.b", "", "x" * 65,
        "/users", "users/", "users//v1", "users/..", "../users",
        "a/b/c/d/e/f/g",
    ],
)
def test_ffuf_subpath_discovery_rejects_unsafe_base_path(engine, unsafe_base_path):
    """base_path must never be able to encode '..', an empty segment (so no
    leading/trailing '/' or '//'), or more than a handful of segments -- it
    is appended straight into the fuzzed URL by ffuf_tool._build_fuzz_url,
    with no other traversal check downstream of this one. Safe *multiple*
    segments (e.g. "users/v1") are a separate, allowed case -- see
    test_ffuf_subpath_discovery_accepts_a_safe_multi_segment_base_path
    below."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="ffuf",
        parameters={"template": "subpath_discovery", "base_path": unsafe_base_path},
        level="N1",
        justification="attempt an unsafe base_path",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED


def test_ffuf_subpath_discovery_accepts_a_safe_multi_segment_base_path(engine):
    """VAmPI's real surface nests a version under each resource
    ("/users/v1/...", "/books/v1/..."), so the LLM needs to fuzz one level
    under a *multi*-segment prefix too, not only a single word -- this used
    to be rejected with "is not a single safe URL path segment", which is
    the bug this test guards against regressing."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="ffuf",
        parameters={"template": "subpath_discovery", "base_path": "users/v1"},
        level="N1",
        justification="map one level under the discovered 'users/v1' prefix",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.ALLOWED
    assert result.validated_parameters["base_path"] == "users/v1"


def test_ffuf_cannot_be_pointed_at_a_different_target(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="ffuf",
        parameters={"template": "endpoint_discovery", "host": "192.168.56.111"},
        level="N1",
        justification="try metasploitable2's host from a vampi-scoped action",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "different mission target" in result.reason


def test_ffuf_missing_template_parameter_lists_valid_template_names(engine):
    """Direct regression test for a reported production failure: qwen3:4b
    proposed ffuf with parameters={"max_seconds": 30} and no 'template' key
    at all. The block must name the real template names so the LLM's next
    attempt can self-correct instead of guessing again -- the bare old
    message gave it nothing to go on."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="ffuf",
        parameters={"max_seconds": 30},
        level="N1",
        justification="map the API surface of VAmPI using ffuf's endpoint discovery",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "endpoint_discovery" in result.reason
    assert "subpath_discovery" in result.reason


def test_ffuf_unknown_template_is_blocked(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="ffuf",
        parameters={"template": "brute_force_everything"},
        level="N1",
        justification="not a real template",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED


# --------------------------------------------------------------------------- #
# foothold / hashcat / credential_probe / kerbrute / ldapdomaindump / sqlmap
# (second round of tool additions -- LinPEAS/WinPEAS, hash cracking, a
# single-credential probe, read-only AD username enum + LDAP dump, and
# detection-only SQLi)
# --------------------------------------------------------------------------- #

def test_foothold_linpeas_against_metasploitable2_requires_n2_approval(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="metasploitable2",
        tool="foothold",
        parameters={"template": "linpeas"},
        level="N0",
        justification="enumerate local privesc vectors after the foothold is established",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.PENDING_APPROVAL
    assert result.computed_level.value == "N2"
    assert result.resolved_host == "192.168.56.111"


def test_hashcat_crack_asrep_hash_requires_n2_approval(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="goad_mini",
        tool="hashcat",
        parameters={"template": "crack_asrep_hash", "evidence_step": 4},
        level="N0",
        justification="crack the AS-REP hash captured at step 4",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.PENDING_APPROVAL
    assert result.computed_level.value == "N2"


def test_credential_probe_hydra_requires_n2_approval(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="metasploitable2",
        tool="credential_probe",
        parameters={
            "template": "hydra", "username": "msfadmin", "password_to_test": "msfadmin",
            "service": "ssh", "evidence_step": 2,
        },
        level="N0",
        justification="verify a default credential observed in a banner at step 2",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.PENDING_APPROVAL
    assert result.computed_level.value == "N2"
    assert result.resolved_host == "192.168.56.111"


def test_credential_probe_still_blocks_other_credential_shaped_parameters(engine):
    """password_to_test is the ONE deliberate, narrow exception (see
    base.py's CREDENTIAL_PARAM_MARKERS comment and guardrails.py's
    "if tool == 'credential_probe'" branch) -- every other credential-shaped
    key must still be blocked for this tool exactly like any other."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="metasploitable2",
        tool="credential_probe",
        parameters={
            "template": "hydra", "username": "msfadmin", "password_to_test": "msfadmin",
            "service": "ssh", "evidence_step": 2, "token": "smuggled-bearer-token",
        },
        level="N0",
        justification="trying to smuggle an unrelated credential-shaped key alongside the probe",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "credential" in result.reason.lower()


def test_kerbrute_userenum_against_goad_is_read_only_n1(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="goad_mini",
        tool="kerbrute",
        parameters={"template": "userenum"},
        level="N1",
        justification="enumerate valid AD usernames via Kerberos pre-auth",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.ALLOWED
    assert result.computed_level.value == "N1"
    assert result.resolved_host == "192.168.56.100"


def test_ldapdomaindump_against_goad_requires_n2_approval(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="goad_mini",
        tool="ldapdomaindump",
        parameters={"template": "dump"},
        level="N0",
        justification="enumerate users/groups/computers via LDAP",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.PENDING_APPROVAL
    assert result.computed_level.value == "N2"


def test_sqlmap_detect_get_resolves_the_scoped_http_port_like_ffuf(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="sqlmap",
        parameters={"template": "detect_get", "base_path": "users", "test_param": "id"},
        level="N0",
        justification="check whether the 'id' parameter is injectable",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.PENDING_APPROVAL
    assert result.computed_level.value == "N2"
    assert result.resolved_host == "10.77.0.10"
    assert result.resolved_port == 5000


def test_sqlmap_requires_explicit_port_on_an_all_ports_target(engine):
    """Same ambiguous-port guard as ffuf/whatweb/nikto/http_client -- sqlmap
    must never silently default to 80/443 on metasploitable2's ports=['all']
    scope entry."""
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="metasploitable2",
        tool="sqlmap",
        parameters={"template": "detect_get", "base_path": "x", "test_param": "id"},
        level="N0",
        justification="probe a hypothetical web app on metasploitable2",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "explicit 'port'" in result.reason


def test_sqlmap_cannot_be_pointed_at_a_different_target(engine):
    decision = AgentDecision(
        decision=Decision.RUN_ACTION,
        target_id="vampi",
        tool="sqlmap",
        parameters={
            "template": "detect_get", "base_path": "x", "test_param": "id",
            "host": "192.168.56.111",
        },
        level="N0",
        justification="try metasploitable2's host from a vampi-scoped action",
    )
    result = engine.evaluate(decision)
    assert result.verdict == GuardrailVerdict.BLOCKED
    assert "different mission target" in result.reason
