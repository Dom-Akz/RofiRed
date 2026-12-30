from rofired.agents.prioritization import prioritize
from rofired.agents.schemas import ConfidenceLevel, Evidence, Finding


def _f(id_, score, confidence):
    return Finding(
        id=id_, target_id="vampi", title=id_, description="d",
        confidence=confidence, cvss_score=score,
        evidence=[Evidence(log_id="l", tool="nmap", excerpt="e")],
    )


def test_higher_cvss_ranks_first():
    low = _f("low", 3.0, ConfidenceLevel.CONFIRMED)
    high = _f("high", 9.1, ConfidenceLevel.TO_VERIFY)
    ranked = prioritize([low, high])
    assert ranked[0].id == "high"


def test_scored_beats_unscored_regardless_of_confidence():
    scored = _f("scored", 2.0, ConfidenceLevel.TO_VERIFY)
    unscored = Finding(
        id="unscored", target_id="vampi", title="unscored", description="d",
        confidence=ConfidenceLevel.CONFIRMED,
        evidence=[Evidence(log_id="l", tool="nmap", excerpt="e")],
    )
    ranked = prioritize([unscored, scored])
    assert ranked[0].id == "scored"


def test_confidence_breaks_ties_on_equal_cvss():
    a = _f("a", 5.0, ConfidenceLevel.TO_VERIFY)
    b = _f("b", 5.0, ConfidenceLevel.CONFIRMED)
    ranked = prioritize([a, b])
    assert ranked[0].id == "b"
