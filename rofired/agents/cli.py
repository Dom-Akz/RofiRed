"""Operator CLI (ch.pdf BF14): start a mission, follow the current plan,
answer N2 approval requests, and trigger the emergency stop at any time.

One mission == one target (rofired/db/store.py's schema: `missions.target_id`
is singular -- see state.py's docstring), so running against several targets
in one invocation just runs one mission after another and reports each.

Usage:
    python -m rofired.agents.cli --targets vampi metasploitable2 goad_mini
    python -m rofired.agents.cli --targets vampi --operator soufiane

At an approval prompt: 'approve', 'refuse', Enter with nothing typed (no
answer -> logged as Store's 'timeout' decision, counted as a refusal per
MissionPolicy.md section 8), 'modify {"json": "parameters"}', or 'stop' for
the emergency stop (obeyed immediately, section 11). Ctrl+C at any point is
also treated as an emergency stop, not a crash.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time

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
    print(f"  resolved host   : {pending.get('resolved_host')}:{pending.get('resolved_port')}")
    print(f"  parameters      : {pending.get('validated_parameters')}")
    print(f"  computed level  : {pending.get('computed_level')}")
    print(f"  justification   : {d.get('justification')}")
    print(f"  expected evidence: {d.get('expected_evidence')}")
    print(f"  risk / note     : {pending.get('guardrail_reason')}")
    print("=" * 70)


class _TerminalClosed(Exception):
    """Raised by _prompt_approval() when stdin hits EOF on the very first
    read. This means there is no live operator at this terminal at all --
    not the same thing as a present operator pressing Enter with nothing
    typed. The distinction matters because Docker's `tty: true` (see
    docker-compose.yml) makes `sys.stdin.isatty()` report True even when
    no one actually attached an interactive session to that pty (e.g. the
    container was started with `docker compose up` instead of
    `docker compose run -it`, or any other non-interactive invocation).
    In that situation `input()` used to return instantly with 'no answer',
    which raced against (and always beat) a human clicking Approve/Refuse
    in the dashboard's Chat tab a few seconds later -- the mission would
    be auto-refused on a timeout before the operator had any real chance
    to answer (MissionPolicy.md section 8 still applies, but only to a
    genuine absence of an answer, not to an unattended pty). Treating EOF
    as 'no live terminal' instead lets this thread step aside and leaves
    the dashboard's poll loop (_wait_for_decision below) as the only path,
    which has no timeout of its own and waits for a real decision."""


def _prompt_approval() -> tuple[str | None, dict | None, str | None]:
    """Returns (decision, modified_parameters, comment). decision is None
    for 'no answer' (-> Store's 'timeout'), or one of
    'approved'/'refused'/'modified'/'emergency_stop'.

    Raises _TerminalClosed if stdin hit EOF -- see that class's docstring.
    """
    try:
        raw = input("approve / refuse / modify {json} / stop > ").strip()
    except EOFError:
        raise _TerminalClosed
    if not raw:
        return None, None, None  # no answer -> timeout (counts as refusal)
    low = raw.lower()
    if low in ("approve", "a", "yes", "y"):
        return "approved", None, None
    if low in ("refuse", "r", "no", "n"):
        return "refused", None, None
    if low in ("stop", "emergencystop", "estop"):
        return "emergency_stop", None, None
    if low.startswith("modify"):
        payload = raw[len("modify"):].strip()
        try:
            return "modified", (json.loads(payload) if payload else {}), None
        except json.JSONDecodeError:
            print("could not parse modification as JSON, treating as refusal")
            return "refused", None, None
    print("unrecognised answer, treating as refusal")
    return "refused", None, None


def _wait_for_decision(store, approval_id: int, poll_interval: float = 0.5):
    """Waits for this approval to be decided either at this terminal or
    from the dashboard's Chat tab -- a mission started with this CLI has no
    in-memory handle the dashboard can resume directly (that path is
    runner.py's, for missions the dashboard itself started), so the shared
    Store (WAL mode, safe for this) is the only channel between the two
    processes. Whichever answers first wins: store.decide() is idempotent,
    so if the terminal's input() call returns after the dashboard already
    answered, it is simply discarded here, not written twice.

    Returns (decision, modified_parameters, comment), same shape as
    _prompt_approval() alone used to return.
    """
    done = threading.Event()
    answer: dict = {}

    def _terminal_worker() -> None:
        try:
            decision, modified, comment = _prompt_approval()
        except _TerminalClosed:
            # No live operator at this terminal (see _TerminalClosed's
            # docstring) -- step aside instead of racing a spurious "no
            # answer" against the dashboard. Don't set `done`: the poll
            # loop below is now the only path to a decision.
            return
        if not done.is_set():
            answer.update(decision=decision, modified=modified, comment=comment, source="terminal")
            done.set()

    if sys.stdin.isatty():
        threading.Thread(target=_terminal_worker, daemon=True).start()
    else:
        print("(stdin is not a terminal -- waiting for an answer from the dashboard's Chat tab)")

    while not done.is_set():
        row = store.get_approval(approval_id)
        if row is not None and row.get("decision") is not None:
            answer.update(
                decision=row["decision"], modified=row.get("modified_parameters"),
                comment=row.get("comment"), source="dashboard",
            )
            done.set()
            break
        time.sleep(poll_interval)

    if answer.get("source") == "dashboard":
        print(f"\n(answered from the dashboard: {answer['decision']})")
    return answer.get("decision"), answer.get("modified"), answer.get("comment")


def run_one_target(policy, target_id: str, operator: str) -> int:
    target_id = TargetId.normalize(target_id).value
    store = Store(config.STORE_DB_PATH)
    try:
        scope_target = policy.scope.get(TargetId.normalize(target_id))
        request_message = scope_target.request_message or f"Start the penetration test on target '{target_id}'."

        mission_db_id = store.start_mission(
            target_id, request_message, config.OLLAMA_MODEL, _policy_hashes(), _arsenal_record(policy),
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
            # Cross-process emergency stop (MissionPolicy.md section 11:
            # obeyed immediately, at any point): the dashboard's stop button
            # has no in-memory GuardrailEngine to flip for a mission running
            # as this CLI process, so it writes stop_requested=1 to the
            # shared Store instead (see app.py's stop_mission and
            # Store.request_stop) -- checked once per turn here, which is
            # as often as this loop has a chance to notice anything.
            if store.stop_requested(mission_db_id):
                runtime.guardrails.trigger_emergency_stop()
                store.end_mission(mission_db_id, "emergency_stop", "emergency stop requested from the dashboard")
                print("Emergency stop requested from the dashboard. Mission halted immediately.")
                return 1

            state = graph.invoke(state)
            status = state.get("status")

            if status == "awaiting_approval":
                _print_pending(state["pending_action"])
                decision, modified, comment = _wait_for_decision(store, state["pending_action"]["approval_id"])
                if decision == "emergency_stop":
                    runtime.guardrails.trigger_emergency_stop()
                    store.end_mission(mission_db_id, "emergency_stop", "operator triggered emergency stop")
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
    parser.add_argument("--targets", nargs="+", required=True, help="Target ids, e.g. vampi metasploitable2 goad_mini")
    parser.add_argument("--operator", default="operator", help="Name recorded against approval decisions")
    args = parser.parse_args(argv)
    return run(args.targets, args.operator)


if __name__ == "__main__":
    sys.exit(main())
