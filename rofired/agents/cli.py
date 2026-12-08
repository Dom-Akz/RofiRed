""" "
Usage:
    python -m rofired.agents.cli --targets webapp linux_machine active_directory
    python -m rofired.agents.cli --targets webapp --operator name
"""

from __future__ import annotations

import argparse
import json
import sys

from rofired.agents import config
from rofired.agents.graph import MissionRuntime, build_graph
from rofired.agents.llm_client import OllamaClient
from rofired.agents.policy_loader import load_all
from rofired.agents.schemas import TargetId
from rofired.db.store import Store


def _policy_hashes() -> dict:
    if not config.MANIFEST_PATH.is_file():
        return {}
    manifest = json.loads(config.MANIFEST_PATH.read_text(encoding="utf-8"))
    return {f["file"]: f["hash"] for f in manifest.get("files", [])}


def _arsenal_record(policy) -> dict:
    return {k: v for k, v in policy.arsenal.raw.items() if k != "_README"}


def _print_pending(pending: dict) -> None:
    d = pending["decision"]
    print("\n=== N2 action awaiting your approval (MissionPolicy.md section 8) ===")
    print(f"  command         : {pending.get('shown_command')}")
    print(f"  target          : {d.get('target_id')}")
    print(
        f"  resolved host   : {pending.get('resolved_host')}:{pending.get('resolved_port')}"
    )
    print(f"  parameters      : {pending.get('validated_parameters')}")
    print(f"  computed level  : {pending.get('computed_level')}")
    print(f"  justification   : {d.get('justification')}")
    print(f"  expected evidence: {d.get('expected_evidence')}")
    print(f"  risk / note     : {pending.get('guardrail_reason')}")
    print("=" * 70)


def _prompt_approval() -> tuple[str | None, dict | None, str | None]:
    try:
        raw = input("approve / refuse / modify {json} / stop > ").strip()
    except EOFError:
        return None, None, None
    if not raw:
        return None, None, None  # no answer -> timeout (counts as refusal)
    low = raw.lower()
    if low in ("approve", "a", "yes", "y"):
        return "approved", None, None
    if low in ("refuse", "r", "no", "n"):
        return "refused", None, None
    if low in ("stop"):
        return "emergency_stop", None, None
    if low.startswith("modify"):
        payload = raw[len("modify") :].strip()
        try:
            return "modified", (json.loads(payload) if payload else {}), None
        except json.JSONDecodeError:
            print("could not parse modification as JSON, treating as refusal")
            return "refused", None, None
    print("unrecognised answer, treating as refusal")
    return "refused", None, None


def run_one_target(policy, target_id: str, operator: str) -> int:
    target_id = TargetId.normalize(target_id).value
    store = Store(config.STORE_DB_PATH)
    try:
        scope_target = policy.scope.get(TargetId.normalize(target_id))
        request_message = (
            scope_target.request_message
            or f"Start the penetration test on target '{target_id}'."
        )

        mission_db_id = store.start_mission(
            target_id,
            request_message,
            config.OLLAMA_MODEL,
            _policy_hashes(),
            _arsenal_record(policy),
        )
        print(f"\nMission {mission_db_id} started on target: {target_id}")

        runtime = MissionRuntime(policy, store, llm=OllamaClient(), operator=operator)
        graph = build_graph(runtime)

        state = {
            "mission_db_id": mission_db_id,
            "target_id": target_id,
            "conversation": [{"role": "user", "content": request_message}],
            "iteration": 0,
            "status": "running",
        }

        while True:
            state = graph.invoke(state)
            status = state.get("status")

            if status == "awaiting_approval":
                _print_pending(state["pending_action"])
                decision, modified, comment = _prompt_approval()
                if decision == "emergency_stop":
                    runtime.guardrails.trigger_emergency_stop()
                    store.end_mission(
                        mission_db_id,
                        "emergency_stop",
                        f"operator {operator} triggered emergency stop",
                    )
                    print("Emergency stop triggered. Mission halted immediately.")
                    return 1
                state["approval_decision"] = decision
                state["approval_operator"] = operator
                state["approval_comment"] = comment
                state["approval_modified_parameters"] = modified
                continue

            if status == "finished":
                store.end_mission(mission_db_id, "completed")
                print(f"\nMission {mission_db_id} finished. Report:\n")
                print(state.get("report_markdown", "(no report generated)"))
                return 0

            if status == "stopped":
                store.end_mission(mission_db_id, "stopped", state.get("stop_reason"))
                print(f"\nMission {mission_db_id} stopped: {state.get('stop_reason')}")
                return 1
    except KeyboardInterrupt:
        store.end_mission(mission_db_id, "emergency_stop", "Ctrl+C")
        print(f"\nEmergency stop (Ctrl+C). Mission {mission_db_id} halted immediately.")
        return 1
    finally:
        store.close()


def run(target_ids: list[str], operator: str) -> int:
    policy = load_all()
    if policy.warnings:
        print("Policy warnings (not fatal, but review before a real campaign):")
        for w in policy.warnings:
            print(f"  - {w}")

    worst = 0
    for target_id in target_ids:
        rc = run_one_target(policy, target_id, operator)
        worst = max(worst, rc)
    return worst


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RofiRed operator CLI")
    parser.add_argument(
        "--targets",
        nargs="+",
        required=True,
        help="Target ids, e.g. WebApp LinuxMachine ActiveDirectory",
    )
    parser.add_argument(
        "--operator",
        default="operator",
        help="Name recorded against approval decisions",
    )
    args = parser.parse_args(argv)
    return run(args.targets, args.operator)


if __name__ == "__main__":
    sys.exit(main())
