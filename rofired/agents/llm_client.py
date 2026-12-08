"""Local Ollama client (ch.pdf 3.2: "LLM open source local via Ollama";
model choice `granite4.2:8b` per the project's own instructions).

Reliability contract (ch.pdf table 2 "Fiabilité", MissionPolicy.md section
11): low, fixed temperature; the model's raw text is parsed through the
strict `AgentDecision` schema; on invalid JSON or a schema violation the
client retries a limited number of times and then raises
`LLMRetryLimitReached`, which the mission graph turns into a `stop` per the
policy's own stop conditions -- it never falls back to guessing a decision.
"""

from __future__ import annotations

import json
import logging
import time
import requests
from dataclasses import dataclass
from typing import Callable, Optional

from pydantic import ValidationError

from rofired.agents import config
from rofired.agents.schemas import AgentDecision


logger = logging.getLogger("rofired.llm_client")


class LLMRetryLimitReached(RuntimeError):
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
        timeout_seconds: int = config.LLM_REQUEST_TIMEOUT_SECONDS,
    ):
        self.host = host.rstrip("/")
        self.model = model
        self.temperature = temperature
        self.max_retries = max_retries
        self.timeout_seconds = timeout_seconds

    def _call_once(self, messages: list[ChatMessage]) -> str:
        resp = requests.post(
            f"{self.host}/api/chat",
            json={
                "model": self.model,
                "messages": [{"role": m.role, "content": m.content} for m in messages],
                "format": "json",
                "stream": False,
                "options": {"temperature": self.temperature},
            },
            timeout=self.timeout_seconds,
        )
        resp.raise_for_status()
        data = resp.json()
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
        messages = [ChatMessage("system", system_prompt), *conversation]
        attempts: list[str] = []
        prompt_text = json.dumps(
            [(m.role, m.content) for m in messages], ensure_ascii=False
        )

        for attempt in range(1, self.max_retries + 1):
            start = time.monotonic()
            try:
                raw = self._call_once(messages)
            except Exception as exc:  # network/timeout/HTTP error
                duration_ms = int((time.monotonic() - start) * 1000)
                attempts.append(f"attempt {attempt}: transport error: {exc}")
                logger.warning(
                    "Ollama call failed (attempt %d/%d): %s",
                    attempt,
                    self.max_retries,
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
                continue

            duration_ms = int((time.monotonic() - start) * 1000)
            try:
                parsed = json.loads(raw)
                decision = AgentDecision.model_validate(parsed)
                if on_attempt:
                    on_attempt(attempt, raw, True, None, duration_ms, prompt_text)
                return decision
            except (json.JSONDecodeError, ValidationError) as exc:
                attempts.append(
                    f"attempt {attempt}: invalid output: {exc}\nraw: {raw[:2000]}"
                )
                logger.warning(
                    "Ollama returned invalid output (attempt %d/%d): %s",
                    attempt,
                    self.max_retries,
                    exc,
                )
                if on_attempt:
                    on_attempt(attempt, raw, False, str(exc), duration_ms, prompt_text)
                # Section 11: tell the model plainly what was wrong and ask again,
                # we do not silently repeat the exact same prompt.
                messages.append(ChatMessage("assistant", raw))
                messages.append(
                    ChatMessage(
                        "user",
                        f"Your last reply did not parse as valid JSON matching the required schema: {exc}. "
                        "Reply again with ONLY a single JSON object matching the schema, no other text.",
                    )
                )

        raise LLMRetryLimitReached(attempts)
