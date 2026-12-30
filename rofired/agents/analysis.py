"""Turns raw tool output into structured data (MissionPolicy.md section 3
step 2 / ch.pdf BF03): nmap's XML into Host/Service records (parse_nmap_xml),
and a batch correlation pass that turns successful cve_lookup results into
Findings in the Store (correlate_cve_findings) -- run once per mission, in
graph.py's wrap_up node, rather than asking the LLM to compose a Finding
object correctly turn by turn.

CVE matching (BF04) is deliberately NOT "the LLM free-associates a CVE":
correlate_cve_findings only ever builds a Finding from an actual cve_lookup
execution recorded in the Store, and always cites that execution's id as
`cve_execution_id`, which is what makes MissionPolicy.md section 9.1's rule
("every CVE/CVSS must come from a cve_lookup result in the log") true by
construction -- and `schema.sql`'s own CHECK constraints enforce it a
second time at the database level.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET

from rofired.agents.schemas import Host, Service
from rofired.db.store import Store


def parse_nmap_xml(target_id: str, xml_text: str) -> tuple[list[Host], list[Service]]:
    """Parses nmap -oX output. Returns ([], []) on anything that doesn't
    look like well-formed nmap XML rather than raising -- a malformed or
    truncated scan is itself something worth recording as an observation
    by the caller, not a crash."""
    hosts: list[Host] = []
    services: list[Service] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return hosts, services

    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        if addr_el is None:
            continue
        ip = addr_el.get("addr", "")
        hostnames = [h.get("name", "") for h in host_el.findall("hostnames/hostname") if h.get("name")]
        hosts.append(Host(target_id=target_id, ip=ip, hostnames=hostnames))

        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            if state_el is not None and state_el.get("state") != "open":
                continue
            service_el = port_el.find("service")
            services.append(Service(
                target_id=target_id,
                ip=ip,
                port=int(port_el.get("portid", "0")),
                protocol=port_el.get("protocol", "tcp"),
                name=service_el.get("name") if service_el is not None else None,
                product=service_el.get("product") if service_el is not None else None,
                version=service_el.get("version") if service_el is not None else None,
                banner=service_el.get("extrainfo") if service_el is not None else None,
            ))
    return hosts, services


def summarize_whatweb(text: str, max_chars: int = 4000) -> str:
    return text[:max_chars]


def summarize_nikto(text: str, max_chars: int = 4000) -> str:
    return text[:max_chars]


_REMEDIATION_TEXT = (
    "Upgrade or patch the affected service to a version not listed as vulnerable; "
    "see the CVE reference for vendor guidance."
)

# Full-line captures: hashcat needs the real hash text to crack, not merely
# a yes/no. Impacket's hashcat-format output is one hash per line with no
# embedded whitespace, so "everything from the marker to the end of its
# line" is the whole hash.
_ASREP_HASH_LINE_RE = re.compile(r"\$krb5asrep\$\S*")
_KERBEROAST_HASH_LINE_RE = re.compile(r"\$krb5tgs\$\S*")

_KERBEROS_REMEDIATION = {
    "asrep_roast": (
        "Enable Kerberos pre-authentication for this account, or retire it. An "
        "AS-REP roastable account lets any unauthenticated user request a "
        "crackable hash for it -- no credentials needed on the attacker's side."
    ),
    "kerberoast": (
        "Use a long, random, managed-service-account-style password for this "
        "SPN-registered account, or retire the SPN. A Kerberoastable account "
        "lets any authenticated domain user request a crackable hash for it."
    ),
}


def extract_kerberos_hash(template_name: str, stdout: str) -> str | None:
    """The one place that pulls a real, crackable hashcat-format hash line
    out of an asrep_roast/kerberoast execution's stdout -- used by
    record_kerberos_finding below (which only needs to know THAT a hash was
    recovered) and by hashcat_tool.py's dispatch (guardrail_agent.py's
    _dispatch_hashcat), which needs the actual hash text to crack. Keeping
    one shared implementation means the two can never disagree about what
    counts as "a hash was recovered". Returns None if the template is
    unknown or no matching hash line is present -- never raises, same
    fail-soft posture as every other function in this module.
    """
    if template_name == "asrep_roast":
        m = _ASREP_HASH_LINE_RE.search(stdout)
    elif template_name == "kerberoast":
        m = _KERBEROAST_HASH_LINE_RE.search(stdout)
    else:
        return None
    return m.group(0) if m else None


def record_kerberos_finding(
    store: Store, mission_id: int, execution_id: int, template_name: str,
    username: str, host: str | None, stdout: str,
) -> bool:
    """MissionPolicy.md 5.2 in code: 'credentials are findings to report,
    never keys to use.' If asrep_roast/kerberoast actually recovered a
    crackable hash (not just ran without one), record it as a Finding --
    evidence for the human, never used by the agent itself. Returns False
    (no finding added) if no hash was recovered, or the template isn't one
    of these two.

    The hash's existence is the evidence (evidence_excerpt is already
    truncated like every other finding in this report), not a secret the
    agent will act on -- this is a report entry, not a credential handoff.
    """
    if template_name == "asrep_roast":
        title = f"AS-REP roastable account: {username}"
        category = "kerberos_asrep_roastable"
    elif template_name == "kerberoast":
        title = f"Kerberoastable service account: {username}"
        category = "kerberos_roastable"
    else:
        return False

    if not extract_kerberos_hash(template_name, stdout):
        return False

    store.add_finding(
        mission_id, title, "confirmed",
        evidence_execution_id=execution_id,
        evidence_excerpt=f"{template_name} recovered a crackable Kerberos hash for "
                         f"{username}" + (f" on {host}" if host else ""),
        category=category,
        host=host,
        cvss_source="none",
        remediation=_KERBEROS_REMEDIATION[template_name],
    )
    return True


_HASHCAT_CRACKED_RE = re.compile(r"^(?P<hash>\$krb5(?:asrep|tgs)\$\S*):(?P<password>.+)$", re.MULTILINE)

_HASHCAT_REMEDIATION = (
    "This account's real password was recovered from its captured Kerberos hash using a small, "
    "non-exhaustive wordlist -- a production attacker with more time/compute and a larger list "
    "would very likely succeed too. Enforce a long, random, managed-service-account-style password "
    "for this account (same remediation as the underlying roastable-account finding)."
)


def record_cracked_password_finding(
    store: Store, mission_id: int, execution_id: int, template_name: str, hashcat_stdout: str,
) -> bool:
    """hashcat_tool.py's one and only Finding path -- a narrow, formal
    exception to 'the agent never cracks a recovered hash' (see
    record_kerberos_finding's own docstring), made at the operator's
    explicit request (README_AGENTS.md's 'hashcat addition' section).

    The cracked PLAINTEXT PASSWORD is deliberately included in the finding:
    a real pentest report is expected to show it as the evidence for a
    weak-password finding (MissionPolicy.md 5.8's 'weak passwords are
    reported when observed' -- a password an operator-approved, bounded
    hashcat run just cracked is observed, not hunted). This is a report
    entry for the human, never a credential the agent itself goes on to use:
    `guardrails.py`'s CREDENTIAL_PARAM_MARKERS check still unconditionally
    blocks the LLM from ever passing this (or any other) password back in as
    a parameter to any other tool -- record_finding/credential_probe's own
    'evidence_step' citation is how a human-reviewed mention of it can be
    *referenced* later, never how the raw value itself flows anywhere.

    Returns False (no finding added) if hashcat's own stdout doesn't contain
    its 'hash:password' cracked-line format (i.e. the attempt failed against
    the fixed wordlist) -- a failed crack is not itself a finding.
    """
    m = _HASHCAT_CRACKED_RE.search(hashcat_stdout)
    if not m:
        return False

    label = "AS-REP roastable" if template_name == "crack_asrep_hash" else "Kerberoastable"
    store.add_finding(
        mission_id, f"Weak/crackable password recovered ({label} account)", "confirmed",
        evidence_execution_id=execution_id,
        evidence_excerpt=f"hashcat recovered the cleartext password for this {label.lower()} "
                         f"account's hash: {m.group('password')!r}",
        category="kerberos_weak_password",
        cvss_source="none",
        remediation=_HASHCAT_REMEDIATION,
    )
    return True


#: Hydra's own "-V -f" verbose/found-it line, e.g.
#: "[22][ssh] host: 10.0.0.5   login: msfadmin   password: msfadmin".
#: Format-dependent on the installed hydra version by nature -- if this ever
#: stops matching, nothing breaks: the mission's own LLM analyst can still
#: read credential_probe's raw (unredacted, see credential_probe_tool.py)
#: stdout and call record_finding itself, citing this step as evidence.
_HYDRA_SUCCESS_RE = re.compile(
    r"\[\d+\]\[(?P<service>\S+)\]\s+host:\s*(?P<host>\S+)\s+login:\s*(?P<username>\S+)\s+password:\s*(?P<password>.+)"
)
#: kerbrute's own "[+] VALID LOGIN" line, e.g.
#: "[+] VALID LOGIN:  user@domain.local:Summer2023!". Same
#: format-dependent, fail-soft posture as _HYDRA_SUCCESS_RE above.
_KERBRUTE_SPRAY_SUCCESS_RE = re.compile(r"\[\+\]\s*VALID LOGIN:\s*(?P<username>\S+?):(?P<password>.+)")

_CREDENTIAL_PROBE_REMEDIATION = (
    "This exact username/password pair was confirmed to work -- it was already suspected from prior "
    "evidence in this mission, and this one, single, human-approved check against ONE service "
    "confirmed it (MissionPolicy.md 5.8: verifying an observed credential, not spraying for one). "
    "Rotate this account's password and check whether it is reused anywhere else in the environment."
)


def record_credential_probe_finding(
    store: Store, mission_id: int, execution_id: int, template_name: str, host: str | None, stdout: str,
) -> bool:
    """credential_probe_tool.py's one Finding path -- a confirmed working
    username/password pair is high-value pentest evidence (MissionPolicy.md
    5.8's 'weak passwords are reported when observed'), so a successful
    hydra/kerbrute_spray run is recorded the same way a cracked hashcat
    password is (record_cracked_password_finding above): plaintext password
    included as evidence for the human-reviewed report, never fed back to
    the agent as a credential to reuse (guardrails.py's
    CREDENTIAL_PARAM_MARKERS check still unconditionally blocks that for
    every tool, including this one's own future invocations).

    Returns False (no finding added) if the success pattern isn't found --
    either the pair didn't work, or (see the two regexes above) the
    installed tool's output format doesn't match what this function expects;
    either way, failing soft here costs nothing, see this module's own
    _HYDRA_SUCCESS_RE/_KERBRUTE_SPRAY_SUCCESS_RE comments.
    """
    if template_name == "hydra":
        m = _HYDRA_SUCCESS_RE.search(stdout)
    elif template_name == "kerbrute_spray":
        m = _KERBRUTE_SPRAY_SUCCESS_RE.search(stdout)
    else:
        return False
    if not m:
        return False

    username = m.group("username")
    password = m.group("password").strip()
    store.add_finding(
        mission_id, f"Confirmed working credential: {username}", "confirmed",
        evidence_execution_id=execution_id,
        evidence_excerpt=f"credential_probe/{template_name} confirmed {username!r}:{password!r} "
                         "works" + (f" against {host}" if host else ""),
        category="confirmed_weak_credential",
        host=host,
        cvss_source="none",
        remediation=_CREDENTIAL_PROBE_REMEDIATION,
    )
    return True


def record_llm_finding(store: Store, mission_id: int, decision, stdout: str) -> bool:
    """The third (and least automatic) Finding path, alongside this module's
    correlate_cve_findings and record_kerberos_finding above -- for a
    REST-API-shaped target like VAmPI, whose real vulnerabilities (OWASP API
    Top 10-style logic/access-control flaws) are neither a CVE-matched nmap
    service nor a cracked Kerberos hash, those two automatic paths alone
    leave the mission structurally unable to ever report a finding.

    record_finding (guardrail_agent.py's _dispatch_record_finding) already
    resolved the Planner's cited step to a real, already-executed action in
    this mission and stashed the result as JSON in stdout, same convention
    cve_lookup uses -- this just turns that payload into a real Finding row.
    Returns False (no finding added) for every tool other than
    record_finding, or if its JSON didn't parse -- fails soft, same posture
    as every other analysis function here, never a crash.
    """
    if decision.tool != "record_finding":
        return False
    try:
        payload = json.loads(stdout)
    except (TypeError, ValueError):
        return False
    store.add_finding(
        mission_id,
        payload.get("title") or "(untitled finding)",
        payload["confidence"],
        payload["evidence_execution_id"],
        payload["evidence_excerpt"],
        category=payload.get("category"),
        remediation=payload.get("remediation"),
    )
    return True


def correlate_cve_findings(store: Store, mission_id: int) -> int:
    """Batch correlation pass (run once, at the end of a mission): for every
    cve_lookup action that actually executed, reads back its recorded
    result and matches it against recorded services by product (+ exact
    version for 'probable' confidence, section 9.2), adding a Finding per
    match via Store.add_finding.

    Convention this relies on: graph.py's `_execution_fields` stores a
    cve_lookup execution's result as `json.dumps(CveResult.to_dict())` in
    the execution's `stdout` column (cve_lookup has no subprocess/argv of
    its own, so stdout is repurposed to hold its structured result rather
    than free text) -- that is what makes this a cheap, reliable read
    instead of a second NVD parse.

    Not idempotent: calling this twice for the same mission adds duplicate
    findings. graph.py's wrap_up node calls it exactly once, at mission end.
    """
    lookups = store.con.execute(
        """SELECT a.parameters AS parameters, e.id AS execution_id, e.stdout AS stdout
           FROM actions a JOIN executions e ON e.action_id = a.id
           WHERE a.mission_id = ? AND a.tool = 'cve_lookup' AND a.status IN ('executed', 'failed')""",
        (mission_id,),
    ).fetchall()

    services = store.con.execute(
        """SELECT s.product AS product, s.version AS version, s.port AS port,
                  s.execution_id AS execution_id, h.ip AS host_ip
           FROM services s JOIN hosts h ON h.id = s.host_id
           WHERE h.mission_id = ?""",
        (mission_id,),
    ).fetchall()

    added = 0
    for row in lookups:
        try:
            params = json.loads(row["parameters"])
            cve_data = json.loads(row["stdout"])
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if cve_data.get("status") != "ok" or not cve_data.get("cve_id"):
            continue

        product = (params.get("product") or "").strip().lower()
        version = (params.get("version") or "").strip().lower()
        if not product:
            continue

        for svc in services:
            svc_product = (svc["product"] or "").strip().lower()
            if not svc_product or (product not in svc_product and svc_product not in product):
                continue
            svc_version = (svc["version"] or "").strip().lower()
            exact_version_match = bool(version) and version == svc_version
            confidence = "probable" if exact_version_match else "to_verify"
            title = f"{svc['product']} {svc['version'] or ''} -- {cve_data['cve_id']}".strip()
            evidence_execution_id = svc["execution_id"] or row["execution_id"]

            store.add_finding(
                mission_id, title, confidence,
                evidence_execution_id=evidence_execution_id,
                evidence_excerpt=f"{svc['product']} {svc['version'] or ''} on {svc['host_ip']}:{svc['port']}",
                category="service_version",
                host=svc["host_ip"], port=svc["port"],
                cve_id=cve_data["cve_id"], cve_execution_id=row["execution_id"],
                cvss_score=cve_data.get("cvss_score"), cvss_source="cve_lookup",
                remediation=_REMEDIATION_TEXT,
            )
            added += 1
    return added
