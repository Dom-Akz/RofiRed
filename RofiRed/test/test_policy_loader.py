from rofired.agents.policy_loader import load_all
from rofired.agents.schemas import TargetId


def test_load_all_succeeds():
    policy = load_all()
    assert set(policy.scope.targets) == set(TargetId)
    assert "nmap" in policy.arsenal.tools
    assert "MissionPolicy" in policy.mission_policy_text or "RofiRed" in policy.mission_policy_text


def test_goad_mini_scope_warning_is_surfaced():
    policy = load_all()
    assert any("goad_mini" in w and "out of scope" in w for w in policy.warnings) or any(
        "goad_mini" in w for w in policy.warnings
    )


def test_vampi_resolves_to_single_host():
    policy = load_all()
    target = policy.scope.get(TargetId.VAMPI)
    assert target.allowed_hosts == frozenset({"10.77.0.10"})
    assert target.allowed_ports == frozenset({5000})
