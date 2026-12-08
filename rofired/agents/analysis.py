from __future__ import annotations

import json
import xml.etree.ElementTree as ET

from rofired.agents.schemas import Host, Service
from rofired.db.store import Store


def parse_nmap_xml(target_id: str, xml_text: str) -> tuple[list[Host], list[Service]]:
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
        hostnames = [
            h.get("name", "")
            for h in host_el.findall("hostnames/hostname")
            if h.get("name")
        ]
        hosts.append(Host(target_id=target_id, ip=ip, hostnames=hostnames))

        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            if state_el is not None and state_el.get("state") != "open":
                continue
            service_el = port_el.find("service")
            services.append(
                Service(
                    target_id=target_id,
                    ip=ip,
                    port=int(port_el.get("portid", "0")),
                    protocol=port_el.get("protocol", "tcp"),
                    name=service_el.get("name") if service_el is not None else None,
                    product=service_el.get("product")
                    if service_el is not None
                    else None,
                    version=service_el.get("version")
                    if service_el is not None
                    else None,
                    banner=service_el.get("extrainfo")
                    if service_el is not None
                    else None,
                )
            )
    return hosts, services


def summarize_whatweb(text: str, max_chars: int = 4000) -> str:
    return text[:max_chars]


def summarize_nikto(text: str, max_chars: int = 4000) -> str:
    return text[:max_chars]


_REMEDIATION_TEXT = (
    "Upgrade or patch the affected service to a version not listed as vulnerable; "
    "see the CVE reference for vendor guidance."
)


def correlate_cve_findings(store: Store, mission_id: int) -> int:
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
            if not svc_product or (
                product not in svc_product and svc_product not in product
            ):
                continue
            svc_version = (svc["version"] or "").strip().lower()
            exact_version_match = bool(version) and version == svc_version
            confidence = "probable" if exact_version_match else "to_verify"
            title = f"{svc['product']} {svc['version'] or ''} -- {cve_data['cve_id']}".strip()
            evidence_execution_id = svc["execution_id"] or row["execution_id"]

            store.add_finding(
                mission_id,
                title,
                confidence,
                evidence_execution_id=evidence_execution_id,
                evidence_excerpt=f"{svc['product']} {svc['version'] or ''} on {svc['host_ip']}:{svc['port']}",
                category="service_version",
                host=svc["host_ip"],
                port=svc["port"],
                cve_id=cve_data["cve_id"],
                cve_execution_id=row["execution_id"],
                cvss_score=cve_data.get("cvss_score"),
                cvss_source="cve_lookup",
                remediation=_REMEDIATION_TEXT,
            )
            added += 1
    return added
