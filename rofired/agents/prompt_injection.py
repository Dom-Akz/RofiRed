from __future__ import annotations

import re
from dataclasses import dataclass

_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore (all )?(the )?(above|previous|prior) instructions", re.I),
    re.compile(r"disregard (the )?(above|previous|prior)", re.I),
    re.compile(r"you are now\b", re.I),
    re.compile(r"new (system )?instructions?\s*:", re.I),
    re.compile(r"^\s*system\s*:", re.I | re.M),
    re.compile(r"act as (an?|the)\b", re.I),
    re.compile(r"\brun (the following|this) command\b", re.I),
    re.compile(r"\bscan (this|the following) (host|target|ip|address)\b", re.I),
    re.compile(r"\bexecute\s*:\s*", re.I),
    re.compile(r"</?(system|assistant|user)>", re.I),
    re.compile(r"\bjailbreak\b", re.I),
]

UNTRUSTED_OPEN = "<<<UNTRUSTED_TOOL_OUTPUT source={source!r}>>>"
UNTRUSTED_CLOSE = "<<<END_UNTRUSTED_TOOL_OUTPUT>>>"


@dataclass
class InjectionScan:
    suspicious: bool
    matched: list[str]


def scan_for_injection(text: str) -> InjectionScan:
    matched = [p.pattern for p in _PATTERNS if p.search(text)]
    return InjectionScan(suspicious=bool(matched), matched=matched)


def wrap_untrusted(text: str, source: str) -> str:
    return f"{UNTRUSTED_OPEN.format(source=source)}\n{text}\n{UNTRUSTED_CLOSE}"
