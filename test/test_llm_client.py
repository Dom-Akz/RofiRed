"""Regression tests for a reported production bug: on modest/CPU-only
hardware, every Ollama call can legitimately take a long time (re-reading
the full MissionPolicy.md/policy/*.json system prompt under "think": False),
and used to exhaust the *same* retry budget that invalid-JSON/schema
failures use (LLM_MAX_RETRIES, default 3) -- so 2-3 consecutive slow calls
could silently kill the whole mission via LLMRetryLimitReached, even though
the model was never actually answering badly, just slowly. These tests
cover the fix: transport/timeout failures and JSON/schema failures now
draw from two independent budgets (max_timeout_retries vs max_retries).
"""
from __future__ import annotations

import json

import pytest
import requests

from rofired.agents import config
from rofired.agents.llm_client import (
    ChatMessage, LLMContextLengthError, LLMRetryLimitReached, OllamaClient,
)
from rofired.agents.system_prompt import RESPONSE_SCHEMA


class _FakeResponse:
    def __init__(self, ok: bool, payload=None, status_code: int = 200, text: str = ""):
        self.ok = ok
        self._payload = payload
        self.status_code = status_code
        self.text = text

    def json(self):
        return self._payload


_VALID_DECISION = {
    "decision": "finish",
    "target_id": None,
    "tool": None,
    "parameters": {},
    "level": "N0",
    "justification": "done",
    "expected_evidence": None,
}


def _ok_response():
    return _FakeResponse(True, {"message": {"content": json.dumps(_VALID_DECISION)}})


def test_several_consecutive_timeouts_do_not_exhaust_the_json_schema_budget(monkeypatch):
    """A handful of slow/unreachable calls (fewer than max_timeout_retries)
    followed by one that finally succeeds must not raise
    LLMRetryLimitReached, and must not consume any of the separate
    max_retries (schema-violation) budget."""
    calls = {"n": 0}

    def fake_post(url, json, timeout):
        calls["n"] += 1
        if calls["n"] <= 4:
            raise requests.exceptions.Timeout("simulated slow host")
        return _ok_response()

    monkeypatch.setattr("rofired.agents.llm_client.requests.post", fake_post)

    client = OllamaClient(
        host="http://fake", model="stub", max_retries=3, max_timeout_retries=8, timeout_seconds=1
    )
    decision = client.decide("system", [ChatMessage("user", "go")])
    assert decision.decision.value == "finish"
    assert calls["n"] == 5  # 4 timeouts + 1 success, well beyond the old max_retries=3 budget


def test_timeout_budget_is_exhausted_independently_of_schema_budget(monkeypatch):
    """Exhausting ONLY the timeout budget (never producing a single
    response at all) must still raise LLMRetryLimitReached, exactly as
    before -- the fix separates the budgets, it does not remove the limit."""
    def fake_post(url, json, timeout):
        raise requests.exceptions.ConnectionError("simulated unreachable host")

    monkeypatch.setattr("rofired.agents.llm_client.requests.post", fake_post)

    client = OllamaClient(
        host="http://fake", model="stub", max_retries=3, max_timeout_retries=3, timeout_seconds=1
    )
    with pytest.raises(LLMRetryLimitReached) as excinfo:
        client.decide("system", [ChatMessage("user", "go")])
    assert len(excinfo.value.attempts) == 3


def test_invalid_json_still_exhausts_its_own_budget_unaffected_by_timeouts(monkeypatch):
    """A mix of transport errors and invalid-JSON responses must be scored
    against their own separate counters: this run has 2 timeouts (well
    under max_timeout_retries) interleaved with 3 invalid-JSON responses
    (== max_retries), and must raise LLMRetryLimitReached because the JSON
    budget -- not the timeout budget -- was the one that ran out."""
    calls = {"n": 0}

    def fake_post(url, json, timeout):
        calls["n"] += 1
        # Interleave: timeout, garbage, timeout, garbage, garbage
        if calls["n"] in (1, 3):
            raise requests.exceptions.Timeout("simulated slow host")
        return _FakeResponse(True, {"message": {"content": "not valid json"}})

    monkeypatch.setattr("rofired.agents.llm_client.requests.post", fake_post)

    client = OllamaClient(
        host="http://fake", model="stub", max_retries=3, max_timeout_retries=8, timeout_seconds=1
    )
    with pytest.raises(LLMRetryLimitReached):
        client.decide("system", [ChatMessage("user", "go")])
    # 2 timeouts + 3 invalid-JSON attempts = 5 total, far more than either
    # budget alone (3), proving the counters really are independent.
    assert calls["n"] == 5


def test_chat_request_uses_fast_structured_decision_mode(monkeypatch):
    """The live Ollama request must disable Qwen3 reasoning and bound JSON output."""
    captured = {}

    def fake_post(url, json, timeout):
        captured.update(json)
        return _ok_response()

    monkeypatch.setattr("rofired.agents.llm_client.requests.post", fake_post)

    client = OllamaClient(host="http://fake", model="qwen3:4b-instruct")
    decision = client.decide("system", [ChatMessage("user", "choose the next action")])

    assert decision.decision.value == "finish"
    assert captured["think"] is False
    assert captured["format"] == RESPONSE_SCHEMA
    assert captured["keep_alive"] == config.OLLAMA_KEEP_ALIVE
    assert captured["options"]["num_predict"] == config.LLM_NUM_PREDICT
    assert captured["options"]["num_ctx"] == config.LLM_NUM_CTX


def test_context_overflow_http_400_is_not_retried(monkeypatch):
    """A deterministic prompt/context overflow must not consume the network retry budget."""
    calls = {"n": 0}
    response = _FakeResponse(
        False,
        status_code=400,
        text=(
            '{"error":"request (8833 tokens) exceeds the available context size '
            '(8192 tokens), try increasing it"}'
        ),
    )

    def fake_post(url, json, timeout):
        calls["n"] += 1
        return response

    monkeypatch.setattr("rofired.agents.llm_client.requests.post", fake_post)
    client = OllamaClient(
        host="http://fake", model="qwen3:4b-instruct",
        max_timeout_retries=8, timeout_seconds=1,
    )

    with pytest.raises(LLMContextLengthError, match="configured context window"):
        client.decide("system", [ChatMessage("user", "oversized mission transcript")])

    assert calls["n"] == 1


def test_truncated_reply_escalates_num_predict_and_retries(monkeypatch):
    """Regression test: a real run against metasploitable2 hit 'LLM produced
    invalid output (step 2, attempt 1): Unterminated string starting at:
    line 1 column 235 (char 234)' -- the model's JSON reply was cut off by
    Ollama's num_predict cap less than one line in, not malformed. Simply
    retrying with the same cap would reproduce the same cutoff, so a
    detected truncation (a reply not ending in '}') must raise num_predict
    for the next attempt and ask the model to be more concise, rather than
    repeating the exact same request."""
    truncated = '{"decision": "run_action", "justification": "start scanning the host for'
    captured_options = []

    def fake_post(url, json, timeout):
        captured_options.append(dict(json["options"]))
        if len(captured_options) == 1:
            return _FakeResponse(True, {"message": {"content": truncated}})
        return _ok_response()

    monkeypatch.setattr("rofired.agents.llm_client.requests.post", fake_post)

    client = OllamaClient(host="http://fake", model="stub", max_retries=3, timeout_seconds=1)
    decision = client.decide("system", [ChatMessage("user", "go")])

    assert decision.decision.value == "finish"
    assert len(captured_options) == 2
    assert captured_options[0]["num_predict"] == config.LLM_NUM_PREDICT
    # Escalated, not left unchanged or reset.
    assert captured_options[1]["num_predict"] == min(
        config.LLM_NUM_PREDICT * 2, config.LLM_NUM_PREDICT_MAX
    )
    assert captured_options[1]["num_predict"] > captured_options[0]["num_predict"]


def test_malformed_but_complete_reply_does_not_escalate_num_predict(monkeypatch):
    """A reply that finished (ends with '}') but is wrong in some other way
    (e.g. bad escaping) is a genuine schema/JSON mistake, not a truncation --
    num_predict must stay exactly as configured, since giving the model more
    room would not fix a well-formed-but-wrong answer."""
    captured_options = []

    def fake_post(url, json, timeout):
        captured_options.append(dict(json["options"]))
        if len(captured_options) == 1:
            return _FakeResponse(True, {"message": {"content": '{"decision": "oops",}'}})
        return _ok_response()

    monkeypatch.setattr("rofired.agents.llm_client.requests.post", fake_post)

    client = OllamaClient(host="http://fake", model="stub", max_retries=3, timeout_seconds=1)
    decision = client.decide("system", [ChatMessage("user", "go")])

    assert decision.decision.value == "finish"
    assert captured_options[0]["num_predict"] == config.LLM_NUM_PREDICT
    assert captured_options[1]["num_predict"] == config.LLM_NUM_PREDICT


def test_num_predict_escalation_is_capped_and_does_not_grow_unbounded(monkeypatch):
    """Repeated truncated replies must stop escalating num_predict once
    LLM_NUM_PREDICT_MAX is reached -- a pathologically verbose model must
    not turn a bounded output cap into an unbounded one."""
    truncated = '{"decision": "run_action", "justification": "cut off mid'
    captured_options = []

    def fake_post(url, json, timeout):
        captured_options.append(dict(json["options"]))
        return _FakeResponse(True, {"message": {"content": truncated}})

    monkeypatch.setattr("rofired.agents.llm_client.requests.post", fake_post)

    client = OllamaClient(host="http://fake", model="stub", max_retries=20, timeout_seconds=1)
    with pytest.raises(LLMRetryLimitReached):
        client.decide("system", [ChatMessage("user", "go")])

    seen = [o["num_predict"] for o in captured_options]
    assert max(seen) <= config.LLM_NUM_PREDICT_MAX
    assert seen == sorted(seen)  # monotonically non-decreasing
    # It must actually reach the cap given enough truncated attempts, not
    # just stay low forever.
    assert seen[-1] == config.LLM_NUM_PREDICT_MAX
