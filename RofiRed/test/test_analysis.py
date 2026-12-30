import json

from rofired.agents.analysis import (
    correlate_cve_findings,
    extract_kerberos_hash,
    parse_nmap_xml,
    record_credential_probe_finding,
    record_cracked_password_finding,
    record_kerberos_finding,
)
from rofired.db.store import Store, now

SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.77.0.10" addrtype="ipv4"/>
    <hostnames><hostname name="vampi.local" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="5000">
        <state state="open"/>
        <service name="http" product="Werkzeug httpd" version="2.0.1" extrainfo="Python 3.9"/>
      </port>
      <port protocol="tcp" portid="9999">
        <state state="closed"/>
        <service name="unknown"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_parse_nmap_xml_extracts_only_open_ports():
    hosts, services = parse_nmap_xml("vampi", SAMPLE_NMAP_XML)
    assert len(hosts) == 1
    assert hosts[0].ip == "10.77.0.10"
    assert hosts[0].hostnames == ["vampi.local"]
    assert len(services) == 1
    assert services[0].port == 5000
    assert services[0].product == "Werkzeug httpd"


def test_parse_nmap_xml_handles_garbage_gracefully():
    hosts, services = parse_nmap_xml("vampi", "not xml at all")
    assert hosts == []
    assert services == []


def _db(tmp_path):
    return Store(tmp_path / "analysis.db")


def _mission(db):
    return db.start_mission("vampi", "start", "test-model", {}, {})


def test_correlate_cve_findings_matches_service_by_product_and_version(tmp_path):
    db = _db(tmp_path)
    mission_id = _mission(db)

    # The nmap execution that found the service.
    nmap_action = db.propose_action(mission_id, 1, "nmap", "vampi", {"template": "version_detection"}, "N1", "why", "ports")
    db.guardrail_verdict(nmap_action, "N1", True)
    t = now()
    nmap_eid = db.record_execution(nmap_action, ["nmap", "-sV"], t, t, 10, 0, False, "...", "")
    db.remember_service(mission_id, "10.77.0.10", 21, name="ftp", product="vsftpd", version="2.3.4", execution_id=nmap_eid)

    # The cve_lookup execution, whose result is stored as JSON in `stdout`
    # per graph.py's _execution_fields convention.
    cve_action = db.propose_action(mission_id, 2, "cve_lookup", None, {"product": "vsftpd", "version": "2.3.4"}, "N0", "check it", None)
    db.guardrail_verdict(cve_action, "N0", True)
    cve_payload = {
        "cve_id": "CVE-2011-2523", "description": "vsftpd backdoor", "cvss_score": 10.0,
        "cvss_vector": "AV:N/AC:L", "published": "2011-07-04", "reference_count": 3,
        "from_cache": False, "looked_up_at": "now", "status": "ok", "error": None,
    }
    cve_eid = db.record_execution(cve_action, ["cve_lookup", "CVE-2011-2523"], t, t, 5, 0, False, json.dumps(cve_payload), "")

    added = correlate_cve_findings(db, mission_id)
    assert added == 1

    findings = db.con.execute("SELECT * FROM findings WHERE mission_id=?", (mission_id,)).fetchall()
    assert len(findings) == 1
    f = findings[0]
    assert f["cve_id"] == "CVE-2011-2523"
    assert f["cvss_source"] == "cve_lookup"
    assert f["confidence"] == "probable"  # exact version match
    assert f["cve_execution_id"] == cve_eid
    assert f["evidence_execution_id"] == nmap_eid
    db.close()


def test_correlate_cve_findings_ignores_not_found_lookups(tmp_path):
    db = _db(tmp_path)
    mission_id = _mission(db)
    cve_action = db.propose_action(mission_id, 1, "cve_lookup", None, {"product": "nonexistent", "version": "0"}, "N0", "check", None)
    db.guardrail_verdict(cve_action, "N0", True)
    t = now()
    payload = {"cve_id": None, "status": "not_found"}
    db.record_execution(cve_action, ["cve_lookup", "(search)"], t, t, 5, 0, False, json.dumps(payload), "")

    added = correlate_cve_findings(db, mission_id)
    assert added == 0
    db.close()


def test_correlate_cve_findings_is_version_sensitive_for_confidence(tmp_path):
    db = _db(tmp_path)
    mission_id = _mission(db)
    nmap_action = db.propose_action(mission_id, 1, "nmap", "vampi", {"template": "version_detection"}, "N1", "why", "ports")
    db.guardrail_verdict(nmap_action, "N1", True)
    t = now()
    nmap_eid = db.record_execution(nmap_action, ["nmap"], t, t, 10, 0, False, "...", "")
    # Service version differs from the version the cve_lookup was run against.
    db.remember_service(mission_id, "10.77.0.10", 21, name="ftp", product="vsftpd", version="2.3.5", execution_id=nmap_eid)

    cve_action = db.propose_action(mission_id, 2, "cve_lookup", None, {"product": "vsftpd", "version": "2.3.4"}, "N0", "check", None)
    db.guardrail_verdict(cve_action, "N0", True)
    payload = {"cve_id": "CVE-2011-2523", "status": "ok", "cvss_score": 10.0}
    db.record_execution(cve_action, ["cve_lookup"], t, t, 5, 0, False, json.dumps(payload), "")

    correlate_cve_findings(db, mission_id)
    f = db.con.execute("SELECT * FROM findings WHERE mission_id=?", (mission_id,)).fetchone()
    assert f["confidence"] == "to_verify"  # product matched, version did not
    db.close()


def _kerberos_execution(db, mission_id, tool_parameters, stdout):
    action = db.propose_action(mission_id, 1, "kerberos", "goad_mini", tool_parameters, "N2", "why", None)
    db.guardrail_verdict(action, "N2", True)
    t = now()
    return db.record_execution(action, ["GetNPUsers.py", "redacted"], t, t, 10, 0, False, stdout, "")


def test_record_kerberos_finding_for_asrep_roast_hash(tmp_path):
    db = _db(tmp_path)
    mission_id = _mission(db)
    eid = _kerberos_execution(
        db, mission_id, {"template": "asrep_roast", "username": "jsnow"},
        "$krb5asrep$23$jsnow@SEVENKINGDOMS.LOCAL:deadbeef...",
    )

    added = record_kerberos_finding(db, mission_id, eid, "asrep_roast", "jsnow", "192.168.56.100", "$krb5asrep$23$jsnow@SEVENKINGDOMS.LOCAL:deadbeef...")
    assert added is True

    f = db.con.execute("SELECT * FROM findings WHERE mission_id=?", (mission_id,)).fetchone()
    assert f["category"] == "kerberos_asrep_roastable"
    assert f["confidence"] == "confirmed"
    assert "jsnow" in f["title"]
    assert f["cve_id"] is None
    db.close()


def test_record_kerberos_finding_for_kerberoast_hash(tmp_path):
    db = _db(tmp_path)
    mission_id = _mission(db)
    stdout = "$krb5tgs$23$*svc_sql$SEVENKINGDOMS.LOCAL$...@..."
    eid = _kerberos_execution(db, mission_id, {"template": "kerberoast", "username": "svc_sql"}, stdout)

    added = record_kerberos_finding(db, mission_id, eid, "kerberoast", "svc_sql", "192.168.56.100", stdout)
    assert added is True

    f = db.con.execute("SELECT * FROM findings WHERE mission_id=?", (mission_id,)).fetchone()
    assert f["category"] == "kerberos_roastable"


def test_record_kerberos_finding_returns_false_when_no_hash_recovered(tmp_path):
    db = _db(tmp_path)
    mission_id = _mission(db)
    eid = _kerberos_execution(
        db, mission_id, {"template": "asrep_roast", "username": "administrator"},
        "[-] User administrator doesn't have UF_DONT_REQUIRE_PREAUTH set",
    )

    added = record_kerberos_finding(
        db, mission_id, eid, "asrep_roast", "administrator", "192.168.56.100",
        "[-] User administrator doesn't have UF_DONT_REQUIRE_PREAUTH set",
    )
    assert added is False
    assert db.con.execute("SELECT COUNT(*) AS n FROM findings WHERE mission_id=?", (mission_id,)).fetchone()["n"] == 0
    db.close()


# --------------------------------------------------------------------------- #
# extract_kerberos_hash (shared by record_kerberos_finding above and
# hashcat's dispatch -- the one place "was a hash recovered" is decided)
# --------------------------------------------------------------------------- #

def test_extract_kerberos_hash_finds_an_asrep_hash_amid_other_output():
    stdout = "[*] Getting TGT for jsnow\n$krb5asrep$23$jsnow@SEVENKINGDOMS.LOCAL:deadbeef\n[*] done"
    assert extract_kerberos_hash("asrep_roast", stdout) == "$krb5asrep$23$jsnow@SEVENKINGDOMS.LOCAL:deadbeef"


def test_extract_kerberos_hash_finds_a_kerberoast_hash():
    stdout = "$krb5tgs$23$*svc_sql$SEVENKINGDOMS.LOCAL$spn*$abcd1234"
    assert extract_kerberos_hash("kerberoast", stdout) == stdout


def test_extract_kerberos_hash_returns_none_when_absent():
    assert extract_kerberos_hash("asrep_roast", "[-] no hash here") is None


def test_extract_kerberos_hash_returns_none_for_an_unknown_template():
    assert extract_kerberos_hash("not_a_real_template", "$krb5asrep$23$x") is None


# --------------------------------------------------------------------------- #
# record_cracked_password_finding (hashcat's one Finding path)
# --------------------------------------------------------------------------- #

def _hashcat_execution(db, mission_id, template_name, stdout):
    action = db.propose_action(
        mission_id, 2, "hashcat", "goad_mini", {"template": template_name, "evidence_step": 1},
        "N2", "why", None,
    )
    db.guardrail_verdict(action, "N2", True)
    t = now()
    return db.record_execution(action, ["hashcat"], t, t, 10, 0, False, stdout, "")


def test_record_cracked_password_finding_records_the_recovered_plaintext(tmp_path):
    db = _db(tmp_path)
    mission_id = _mission(db)
    stdout = "hashcat -m 18200: CRACKED\n$krb5asrep$23$jsnow@SEVENKINGDOMS.LOCAL:deadbeef:Summer2023!"
    eid = _hashcat_execution(db, mission_id, "crack_asrep_hash", stdout)

    added = record_cracked_password_finding(db, mission_id, eid, "crack_asrep_hash", stdout)
    assert added is True

    f = db.con.execute("SELECT * FROM findings WHERE mission_id=?", (mission_id,)).fetchone()
    assert f["category"] == "kerberos_weak_password"
    assert f["confidence"] == "confirmed"
    assert "Summer2023!" in f["evidence_excerpt"]
    db.close()


def test_record_cracked_password_finding_returns_false_when_not_cracked(tmp_path):
    db = _db(tmp_path)
    mission_id = _mission(db)
    stdout = "hashcat -m 18200: not cracked against the configured wordlist"
    eid = _hashcat_execution(db, mission_id, "crack_asrep_hash", stdout)

    added = record_cracked_password_finding(db, mission_id, eid, "crack_asrep_hash", stdout)
    assert added is False
    assert db.con.execute("SELECT COUNT(*) AS n FROM findings WHERE mission_id=?", (mission_id,)).fetchone()["n"] == 0
    db.close()


# --------------------------------------------------------------------------- #
# record_credential_probe_finding (hydra/kerbrute_spray's one Finding path)
# --------------------------------------------------------------------------- #

def _credential_probe_execution(db, mission_id, template_name, stdout):
    action = db.propose_action(
        mission_id, 2, "credential_probe", "metasploitable2",
        {"template": template_name, "evidence_step": 1}, "N2", "why", None,
    )
    db.guardrail_verdict(action, "N2", True)
    t = now()
    return db.record_execution(action, ["hydra"], t, t, 10, 0, False, stdout, "")


def test_record_credential_probe_finding_records_a_successful_hydra_login(tmp_path):
    db = _db(tmp_path)
    mission_id = _mission(db)
    stdout = "[22][ssh] host: 192.168.56.111   login: msfadmin   password: msfadmin"
    eid = _credential_probe_execution(db, mission_id, "hydra", stdout)

    added = record_credential_probe_finding(db, mission_id, eid, "hydra", "192.168.56.111", stdout)
    assert added is True

    f = db.con.execute("SELECT * FROM findings WHERE mission_id=?", (mission_id,)).fetchone()
    assert f["category"] == "confirmed_weak_credential"
    assert "msfadmin" in f["title"]
    assert "msfadmin" in f["evidence_excerpt"]
    db.close()


def test_record_credential_probe_finding_records_a_successful_kerbrute_spray(tmp_path):
    db = _db(tmp_path)
    mission_id = _mission(db)
    stdout = "[+] VALID LOGIN:  jsnow@sevenkingdoms.local:Winter!23"
    eid = _credential_probe_execution(db, mission_id, "kerbrute_spray", stdout)

    added = record_credential_probe_finding(db, mission_id, eid, "kerbrute_spray", "192.168.56.100", stdout)
    assert added is True

    f = db.con.execute("SELECT * FROM findings WHERE mission_id=?", (mission_id,)).fetchone()
    assert f["category"] == "confirmed_weak_credential"
    db.close()


def test_record_credential_probe_finding_returns_false_when_the_attempt_failed(tmp_path):
    db = _db(tmp_path)
    mission_id = _mission(db)
    stdout = "[ERROR] could not connect"
    eid = _credential_probe_execution(db, mission_id, "hydra", stdout)

    added = record_credential_probe_finding(db, mission_id, eid, "hydra", "192.168.56.111", stdout)
    assert added is False
    db.close()
