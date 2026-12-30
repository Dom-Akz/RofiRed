"""Regression test for a reported dashboard bug: an N2 approval was shown
in the CLI's terminal output, but the dashboard's Chat tab reported "No
answer from the operator -- counted as a refusal" before the operator had
any real chance to click Approve/Refuse.

Root cause: Docker Compose's `tty: true` (docker-compose.yml) makes
`sys.stdin.isatty()` return True inside the container even when no one is
actually attached and typing into that pty (e.g. the mission was started
with `docker compose up` rather than `docker compose run -it`). cli.py's
`_wait_for_decision` then started its terminal-input thread, whose
`input()` call hit EOF immediately (nothing was ever written to that
stdin), instantly resolving with "no answer" -- always beating a human
who needs several real seconds to open the dashboard and click a button.

The fix makes `_prompt_approval` raise `_TerminalClosed` on EOF instead of
returning "no answer", and `_wait_for_decision`'s terminal thread now steps
aside silently on that signal instead of racing a spurious timeout against
the dashboard. These tests simulate exactly that situation: `isatty()`
patched to True, `input()` patched to raise EOFError immediately, and a
"dashboard" decision arriving a little later -- the real operator's answer
must still win.
"""
from __future__ import annotations

import builtins
import threading
import time

import pytest

from rofired.agents import cli


class _FakeStdin:
    """Stand-in for sys.stdin exposing only what _wait_for_decision touches
    (isatty()) -- avoids monkeypatching an attribute onto the real stdin
    object, which may not support arbitrary attribute assignment under a
    test runner's own capture machinery."""

    def __init__(self, is_a_tty: bool):
        self._is_a_tty = is_a_tty

    def isatty(self) -> bool:
        return self._is_a_tty


class _FakeStore:
    """Minimal stand-in for rofired.db.store.Store, as far as
    _wait_for_decision's polling loop needs: get_approval(approval_id)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._decision = None

    def get_approval(self, approval_id):
        with self._lock:
            if self._decision is None:
                return None
            return dict(self._decision)

    def answer_later(self, delay_seconds: float, decision: str, modified=None, comment=None):
        def _worker():
            time.sleep(delay_seconds)
            with self._lock:
                self._decision = {"decision": decision, "modified_parameters": modified, "comment": comment}
        threading.Thread(target=_worker, daemon=True).start()


def test_eof_on_an_unattended_pty_does_not_preempt_a_later_dashboard_answer(monkeypatch):
    """stdin reports isatty()==True (Docker's `tty: true`) but nothing is
    ever written to it, so input() raises EOFError on the very first read
    -- this must NOT be treated as 'no answer -> timeout'. The dashboard
    answering ~0.2s later must be the decision that wins."""
    monkeypatch.setattr(cli.sys, "stdin", _FakeStdin(is_a_tty=True))

    def _eof_input(_prompt):
        raise EOFError

    monkeypatch.setattr(builtins, "input", _eof_input)

    store = _FakeStore()
    store.answer_later(0.2, "approved", comment="clicked from the dashboard")

    decision, modified, comment = cli._wait_for_decision(store, approval_id=1, poll_interval=0.05)

    assert decision == "approved"
    assert comment == "clicked from the dashboard"


def test_a_present_operator_pressing_enter_with_nothing_typed_still_times_out(monkeypatch):
    """This is the genuine, intended 'no answer -> timeout' path (section
    8): a real interactive terminal where the operator pressed Enter
    without typing anything. input() returns an empty string (no
    EOFError), so it must still resolve as 'no answer' quickly, rather
    than waiting indefinitely for a dashboard that may never answer."""
    monkeypatch.setattr(cli.sys, "stdin", _FakeStdin(is_a_tty=True))
    monkeypatch.setattr(builtins, "input", lambda _prompt: "")

    store = _FakeStore()  # never answers from the dashboard in this test

    decision, modified, comment = cli._wait_for_decision(store, approval_id=1, poll_interval=0.05)

    assert decision is None  # cli.py's run_one_target treats this as "timeout"


def test_non_tty_stdin_never_starts_a_terminal_thread_at_all(monkeypatch):
    """When stdin genuinely isn't a terminal (isatty() is False), no
    terminal thread should start -- the dashboard's answer is the only
    path, with no EOF race possible at all."""
    monkeypatch.setattr(cli.sys, "stdin", _FakeStdin(is_a_tty=False))

    def _unexpected_input(_prompt):
        raise AssertionError("input() must never be called when stdin is not a tty")

    monkeypatch.setattr(builtins, "input", _unexpected_input)

    store = _FakeStore()
    store.answer_later(0.1, "refused", comment="from the dashboard, no terminal involved")

    decision, modified, comment = cli._wait_for_decision(store, approval_id=1, poll_interval=0.05)

    assert decision == "refused"
