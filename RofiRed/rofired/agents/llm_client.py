"""Local Ollama client (ch.pdf 3.2: "LLM open source local via Ollama";
currently run with `qwen3:8b`, config.py's/ROFIRED_OLLAMA_MODEL's default).

Reliability contract (ch.pdf table 2 "Fiabilité", MissionPolicy.md section
11): low, fixed temperature; the model's raw text is parsed through the
strict `AgentDecision` schema; on invalid JSON or a schema violation the
client retries a limited number of times and then raises
`LLMRetryLimitReached`, which the mission graph turns into a `stop` per the
policy's own stop conditions -- it never falls back to guessing a decision.

A slow-but-reachable host (a request that times out or a transport error)
is tracked against its own, separate and more generous retry budget
(config.LLM_MAX_TIMEOUT_RETRIES) rather than the schema-violation budget
above (config.LLM_MAX_RETRIES): a few slow calls on modest hardware are not
the same failure as the model repeatedly answering with garbage, and must
not be able to exhaust the same counter. See decide()'s docstring/body.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Callable, Optional

from pydantic import ValidationError

from rofired.agents import config
from rofired.agents.schemas import AgentDecision
from rofired.agents.system_prompt import RESPONSE_SCHEMA

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None  # type: ignore[assignment]

logger = logging.getLogger("rofired.llm_client")


def _looks_truncated(raw: str) -> bool:
    """True when `raw` was very likely cut off mid-generation by Ollama's
    `num_predict` cap rather than returned as a complete (if malformed)
    response.

    A model that finishes generating a full reply but gets some field wrong
    (bad escaping, an extra comma, the wrong type) still emits the closing
    `}` of the top-level JSON object. A reply cut off by the token budget
    never reaches it. This is a cheap, reliable way to tell "wrong" apart
    from "unfinished" without trying to parse the broken JSON itself.
    """
    stripped = raw.rstrip()
    return not stripped.endswith("}")


class LLMContextLengthError(RuntimeError):
    """The prompt exceeds Ollama's configured context window.

    This is a deterministic request-size problem, not a transient transport
    failure. Retrying the same messages cannot fix it.
    """


class LLMRetryLimitReached(RuntimeError):
    """Section 11: 'Invalid output is rejected. You may retry a limited
    number of times; after that, the mission stops.'"""

    def __init__(self, attempts: list[str]):
        super().__init__(f"LLM produced invalid output {len(attempts)} times in a row")
        self.attempts = attempts


@dataclass
class ChatMessage:
    role: str  # "system" | "user" | "assistant"
    content: str


class OllamaClient:
    def __init__(
        self,
        host: str = config.OLLAMA_HOST,
        model: str = config.OLLAMA_MODEL,
        temperature: float = config.LLM_TEMPERATURE,
        max_retries: int = config.LLM_MAX_RETRIES,
        max_timeout_retries: int = config.LLM_MAX_TIMEOUT_RETRIES,
        timeout_seconds: int = config.LLM_REQUEST_TIMEOUT_SECONDS,
    ):
        if requests is None:
            raise RuntimeError(
                "the 'requests' package is required for OllamaClient; pip install requests"
            )
        self.host = host.rstrip("/")
        self.model = model
        self.temperature = temperature
        self.max_retries = max_retries
        self.max_timeout_retries = max_timeout_retries
        self.timeout_seconds = timeout_seconds

    def _call_once(self, messages: list[ChatMessage], num_predict: int) -> str:
        payload = {
            "model": self.model,
            # Qwen3 supports an explicit non-thinking mode. The old True
            # setting caused extremely long reasoning traces before every
            # structured action decision.
            "think": False,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            # Reuse the same compact decision schema shown in the system prompt
            # so Ollama constrains generation, not just the prose instructions.
            "format": RESPONSE_SCHEMA,
            "stream": False,
            # Keep the model resident between consecutive mission decisions.
            "keep_alive": config.OLLAMA_KEEP_ALIVE,
            "options": {
                "temperature": self.temperature,
                "num_ctx": config.LLM_NUM_CTX,
                # AgentDecision is deliberately small; cap output to prevent
                # runaway generations while leaving room for a complete JSON reply.
                # `num_predict` is a per-call argument (not always
                # config.LLM_NUM_PREDICT) so decide() can escalate it on a
                # detected truncation without this method knowing about retries.
                "num_predict": num_predict,
            },
        }

        resp = requests.post(
            f"{self.host}/api/chat",
            json=payload,
            timeout=self.timeout_seconds,
        )

        if not resp.ok:
            body = resp.text[:4000]
            lowered = body.lower()
            if resp.status_code == 400 and (
                "exceeds the available context size" in lowered
                or "context length" in lowered and "exceeds" in lowered
                or "context window" in lowered and "exceeds" in lowered
            ):
                raise LLMContextLengthError(
                    f"Ollama rejected the prompt because it exceeds the configured "
                    f"context window ({config.LLM_NUM_CTX} tokens). Increase "
                    f"ROFIRED_LLM_NUM_CTX or reduce/compact mission conversation history. "
                    f"Ollama response: {body}"
                )
            raise RuntimeError(f"Ollama HTTP {resp.status_code}: {body}")

        data = resp.json()

        if "message" not in data or "content" not in data["message"]:
            raise RuntimeError(f"Unexpected Ollama response: {str(data)[:2000]}")

        return data["message"]["content"]

    def decide(
        self,
        system_prompt: str,
        conversation: list[ChatMessage],
        on_attempt: Optional[
            Callable[
                [int, Optional[str], bool, Optional[str], Optional[int], str], None
            ]
        ] = None,
    ) -> AgentDecision:
        """`conversation` is the running mission transcript (memory summary,
        latest tool result wrapped as untrusted data, etc.) as user/assistant
        turns; the binding system prompt is always sent fresh, in full, on
        every call -- it is never summarised or dropped to save tokens.

        `on_attempt`, if given, is called after every attempt (successful or
        not) with (attempt_number, raw_text_or_None, valid, error_or_None,
        duration_ms, prompt_text) so the caller can log it (ch.pdf BF10 /
        Store.record_llm_call) without this client needing to know about
        persistence at all.
        """
        messages = [ChatMessage("system", system_prompt), *conversation]
        attempts: list[str] = []
        prompt_text = json.dumps(
            [(m.role, m.content) for m in messages], ensure_ascii=False
        )

        # Two independent retry budgets, not one shared counter (see
        # config.py's LLM_MAX_RETRIES/LLM_MAX_TIMEOUT_RETRIES docstrings).
        # A slow-but-eventually-responsive Ollama host (a real, reachable
        # timeout/transport failure) and a fast-but-wrong model response
        # (invalid JSON/schema) are different failure modes with different
        # fixes -- conflating them under one `max_retries` meant a handful
        # of genuinely slow calls (each up to LLM_REQUEST_TIMEOUT_SECONDS)
        # could silently exhaust the whole budget and kill the mission via
        # LLMRetryLimitReached, even though the model was never actually
        # producing bad output.
        timeout_attempts_used = 0
        json_attempts_used = 0
        attempt = 0
        # Escalated on a detected truncation (see _looks_truncated below) and
        # never reset for the rest of this decide() call, capped at
        # config.LLM_NUM_PREDICT_MAX -- a plain "retry with the same cap"
        # would just reproduce the same cutoff for a model that reliably
        # needs more room (e.g. a verbose justification/parameters block).
        current_num_predict = config.LLM_NUM_PREDICT

        while True:
            attempt += 1
            start = time.monotonic()
            try:
                raw = self._call_once(messages, current_num_predict)
            except LLMContextLengthError as exc:
                # This request cannot succeed unchanged. Record one diagnostic
                # event and fail immediately instead of consuming the timeout
                # retry budget with identical oversized prompts.
                duration_ms = int((time.monotonic() - start) * 1000)
                logger.error("Ollama context limit exceeded: %s", exc)
                if on_attempt:
                    on_attempt(attempt, None, False, str(exc), duration_ms, prompt_text)
                raise
            except Exception as exc:  # network/timeout/other HTTP error
                duration_ms = int((time.monotonic() - start) * 1000)
                timeout_attempts_used += 1
                attempts.append(
                    f"attempt {attempt}: transport error "
                    f"({timeout_attempts_used}/{self.max_timeout_retries}): {exc}"
                )
                logger.warning(
                    "Ollama call failed (transport attempt %d/%d, overall attempt %d): %s",
                    timeout_attempts_used,
                    self.max_timeout_retries,
                    attempt,
                    exc,
                )
                if on_attempt:
                    on_attempt(
                        attempt,
                        None,
                        False,
                        f"transport error: {exc}",
                        duration_ms,
                        prompt_text,
                    )
                if timeout_attempts_used >= self.max_timeout_retries:
                    raise LLMRetryLimitReached(attempts)
                continue

            duration_ms = int((time.monotonic() - start) * 1000)
            try:
                parsed = json.loads(raw)
                decision = AgentDecision.model_validate(parsed)
                if on_attempt:
                    on_attempt(attempt, raw, True, None, duration_ms, prompt_text)
                return decision
            except (json.JSONDecodeError, ValidationError) as exc:
                json_attempts_used += 1
                truncated = isinstance(exc, json.JSONDecodeError) and _looks_truncated(raw)
                attempts.append(
                    f"attempt {attempt}: invalid output "
                    f"({json_attempts_used}/{self.max_retries}"
                    f"{', likely truncated by num_predict' if truncated else ''}): "
                    f"{exc}\nraw: {raw[:2000]}"
                )
                logger.warning(
                    "Ollama returned invalid output (schema attempt %d/%d, overall attempt %d, "
                    "num_predict=%d, likely_truncated=%s): %s",
                    json_attempts_used,
                    self.max_retries,
                    attempt,
                    current_num_predict,
                    truncated,
                    exc,
                )
                if on_attempt:
                    on_attempt(attempt, raw, False, str(exc), duration_ms, prompt_text)
                if json_attempts_used >= self.max_retries:
                    raise LLMRetryLimitReached(attempts)
                # Section 11: tell the model plainly what was wrong and ask again,
                # we do not silently repeat the exact same prompt.
                messages.append(ChatMessage("assistant", raw))
                if truncated and current_num_predict < config.LLM_NUM_PREDICT_MAX:
                    # The reply was cut off by the token cap, not malformed --
                    # retrying with the same cap would just cut it off again
                    # in the same place. Give the next attempt more room and
                    # ask the model to spend fewer of those tokens on prose.
                    current_num_predict = min(
                        current_num_predict * 2, config.LLM_NUM_PREDICT_MAX
                    )
                    messages.append(
                        ChatMessage(
                            "user",
                            "Your last reply was cut off before it finished (it did not end with "
                            "'}'), so it did not parse as valid JSON. Reply again with ONLY a "
                            "single complete JSON object matching the schema, no other text, and "
                            "keep 'justification' to one short sentence so the full reply fits.",
                        )
                    )
                else:
                    messages.append(
                        ChatMessage(
                            "user",
                            f"Your last reply did not parse as valid JSON matching the required schema: {exc}. "
                            "Reply again with ONLY a single JSON object matching the schema, no other text.",
                        )
                    )
