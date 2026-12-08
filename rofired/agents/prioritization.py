from __future__ import annotations

from rofired.agents.schemas import ConfidenceLevel, Finding

_CONFIDENCE_RANK = {
    ConfidenceLevel.CONFIRMED: 2,
    ConfidenceLevel.PROBABLE: 1,
    ConfidenceLevel.TO_VERIFY: 0,
}


def _sort_key(finding: Finding) -> tuple:
    has_score = finding.cvss_score is not None
    score = finding.cvss_score if has_score else -1.0
    return (has_score, score, _CONFIDENCE_RANK[finding.confidence])


def prioritize(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=_sort_key, reverse=True)
