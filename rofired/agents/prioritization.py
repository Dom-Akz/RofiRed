"""Ranks findings by CVSS score and evidence strength (MissionPolicy.md
section 9.3, ch.pdf BF05). Pure function over Finding objects -- no I/O,
easy to unit test.
"""
from __future__ import annotations

from rofired.agents.schemas import ConfidenceLevel, Finding

_CONFIDENCE_RANK = {
    ConfidenceLevel.CONFIRMED: 2,
    ConfidenceLevel.PROBABLE: 1,
    ConfidenceLevel.TO_VERIFY: 0,
}


def _sort_key(finding: Finding) -> tuple:
    # Higher CVSS first; missing CVSS sorts after any scored finding,
    # regardless of confidence (section 9.3: rank by CVSS first). Within a
    # CVSS tier, more confident evidence ranks higher.
    has_score = finding.cvss_score is not None
    score = finding.cvss_score if has_score else -1.0
    return (has_score, score, _CONFIDENCE_RANK[finding.confidence])


def prioritize(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=_sort_key, reverse=True)
