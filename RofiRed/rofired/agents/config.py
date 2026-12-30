"""Filesystem layout and small runtime knobs.

Everything here is intentionally tiny and overridable by environment
variable, so the same code runs from the repo in-place, from a packaged
install, or inside a test that points PROJECT_ROOT somewhere disposable.
"""

from __future__ import annotations

import os
from pathlib import Path

# rofired/agents/config.py -> parents[2] is the project root (contains
# policy/, integrity/, rofired/, scripts/, test/).
_PACKAGE_DIR = Path(__file__).resolve()
PROJECT_ROOT = Path(os.environ.get("ROFIRED_PROJECT_ROOT", _PACKAGE_DIR.parents[2]))

POLICY_DIR = PROJECT_ROOT / "policy"
INTEGRITY_DIR = PROJECT_ROOT / "integrity"
DATA_DIR = PROJECT_ROOT / "data"

MISSION_POLICY_PATH = POLICY_DIR / "MissionPolicy.md"
POLICY_JSON_PATH = POLICY_DIR / "policy.json"
SCOPE_JSON_PATH = POLICY_DIR / "scope.json"
ARSENAL_JSON_PATH = POLICY_DIR / "arsenal.json"
MANIFEST_PATH = INTEGRITY_DIR / "policy.manifest.json"

#: Backs rofired/db/store.py's Store -- the one mission database (missions,
#: actions, events, executions, hosts/services, findings, and the cve_cache
#: table CVE lookups are cached in; see tools/cve_lookup_tool.py's docstring).
STORE_DB_PATH = Path(
    os.environ.get("ROFIRED_DB_PATH", str(DATA_DIR / "rofired.sqlite3"))
)

# --- LLM -------------------------------------------------------------------- #
OLLAMA_HOST = os.environ.get("ROFIRED_OLLAMA_HOST", "http://localhost:11434")
# Bumped from qwen3:4b-instruct to the normal (non -instruct, hybrid
# thinking/non-thinking) qwen3:8b -- one size class up, for better
# instruction-following on the AgentDecision schema (see README_AGENTS.md's
# "Agent split + LLM bump" section for why). Still fully overridable.
OLLAMA_MODEL = os.environ.get("ROFIRED_OLLAMA_MODEL", "qwen3:8b")
OLLAMA_KEEP_ALIVE = os.environ.get("ROFIRED_OLLAMA_KEEP_ALIVE", "30m")
LLM_TEMPERATURE = float(os.environ.get("ROFIRED_LLM_TEMPERATURE", "0.1"))
# LLM_MAX_RETRIES is the budget for one failure mode only: the model
# answering *in time* but with invalid JSON/a schema violation (section 11).
# A slow-but-reachable Ollama host (e.g. CPU-only inference re-reading the
# full MissionPolicy.md/policy/*.json system prompt on every call) is a
# different failure mode entirely and gets its own, more generous budget
# below (LLM_MAX_TIMEOUT_RETRIES) -- see llm_client.py's decide(), which
# tracks the two counters independently so a handful of slow calls can't
# silently burn through the same budget a run of garbled JSON would.
LLM_MAX_RETRIES = int(os.environ.get("ROFIRED_LLM_MAX_RETRIES", "3"))
LLM_MAX_TIMEOUT_RETRIES = int(os.environ.get("ROFIRED_LLM_MAX_TIMEOUT_RETRIES", "8"))
# Default raised from 600s: on modest/CPU-only hardware, a single call that
# re-reads the full system prompt (MissionPolicy.md + policy/*.json) under
# "think": False can still legitimately take longer than 600s per attempt.
# Still fully overridable via ROFIRED_LLM_TIMEOUT.
LLM_REQUEST_TIMEOUT_SECONDS = int(os.environ.get("ROFIRED_LLM_TIMEOUT", "1800"))
LLM_NUM_CTX = int(os.environ.get("ROFIRED_LLM_NUM_CTX", "16384"))
# AgentDecision is a compact JSON object, but 512 proved too tight in a real
# run: a mission against metasploitable2 hit "LLM produced invalid output
# (step 2, attempt 1): Unterminated string starting at: line 1 column 235
# (char 234)" -- the model's reply was cut off by the token cap less than
# one line into a well-formed, schema-constrained JSON object. A 512-token
# budget should comfortably cover ~2000+ characters, so getting cut off at
# char 234 is consistent with qwen3:8b still spending some of that budget
# on reasoning tokens even under "think": False (Ollama/qwen3 do not always
# fully suppress this depending on version), leaving too little left for
# the actual decision once a non-trivial "justification" sentence and a
# "parameters" object are added. Raised to give real headroom; llm_client.py
# additionally detects a truncated (non-"}"-terminated) reply and escalates
# this value further on retry, up to LLM_NUM_PREDICT_MAX, rather than
# retrying with the exact same cap that just failed.
LLM_NUM_PREDICT = int(os.environ.get("ROFIRED_LLM_NUM_PREDICT", "1536"))
# Hard ceiling for llm_client.py's truncation-triggered escalation of
# num_predict within a single decide() call -- never raised past this even
# after repeated truncated replies, so a pathologically verbose model still
# can't turn "bounded output" into "unbounded output".
LLM_NUM_PREDICT_MAX = int(os.environ.get("ROFIRED_LLM_NUM_PREDICT_MAX", "4096"))
# --- cve_lookup / NVD --------------------------------------------------------- #
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# NVD's public (no API key) rate limit is ~5 requests / 30s. Stay comfortably
# under it; MissionPolicy.md 6.5 says the agent must not hammer this on a
# "wait" result, it must plan something else instead.
NVD_MIN_SECONDS_BETWEEN_CALLS = float(os.environ.get("ROFIRED_NVD_MIN_INTERVAL", "7.0"))
CVE_CACHE_TTL_SECONDS = int(os.environ.get("ROFIRED_CVE_CACHE_TTL", str(7 * 24 * 3600)))

# --- Mission loop ------------------------------------------------------------- #
MAX_MISSION_ITERATIONS = int(os.environ.get("ROFIRED_MAX_ITERATIONS", "200"))

# --- ffuf (endpoint/content-discovery fuzzer; rofired/agents/tools/ffuf_tool.py) #
# Fixed, policy-controlled wordlist -- never an LLM/arsenal parameter (see the
# file's own header and arsenal.json's "ffuf" _README note). Overridable so a
# supervisor can point this at an extended/updated list without a code change.
FFUF_WORDLIST_PATH = Path(
    os.environ.get("ROFIRED_FFUF_WORDLIST", str(POLICY_DIR / "wordlists" / "api_endpoints.txt"))
)

# --- Kerberoasting foothold credential (rofired/agents/tools/kerberos_tool.py) --
# Deliberately NOT an AgentDecision/LLM parameter: MissionPolicy.md 5.2 forbids
# the agent from ever using a credential it discovered itself. This is the one
# account the operator has already explicitly cleared for this one action,
# set here (or via env var) before a campaign -- never logged in plaintext
# anywhere; kerberos_tool.py redacts it from argv/stdout before anything is
# persisted to the Store or shown in an approval prompt. Pending the
# supervisor's sign-off on this credential-reuse exception (see README).
AD_FOOTHOLD_USERNAME = os.environ.get("ROFIRED_AD_FOOTHOLD_USERNAME")
AD_FOOTHOLD_PASSWORD = os.environ.get("ROFIRED_AD_FOOTHOLD_PASSWORD")

# --- "Build a foothold mechanism" credentials (rofired/agents/tools/foothold_tool.py) --
# Same posture as AD_FOOTHOLD_USERNAME/PASSWORD above, extended from "request a
# Kerberos ticket" to "log in and run ONE fixed, vendored enumeration script"
# (LinPEAS/WinPEAS) -- never an AgentDecision/LLM parameter, never the
# agent's choice of account, set by the operator out of band before a mission.
# Two separate pairs (not a shared/reused one) so the operator can grant
# exactly the access this round's addition needs and nothing more: the Linux
# pair is only ever used against metasploitable2, the Windows pair only ever
# against goad_mini (foothold_tool.py enforces both restrictions directly,
# never relying on scope.json alone to keep them apart).
LINUX_FOOTHOLD_USERNAME = os.environ.get("ROFIRED_LINUX_FOOTHOLD_USERNAME")
LINUX_FOOTHOLD_PASSWORD = os.environ.get("ROFIRED_LINUX_FOOTHOLD_PASSWORD")
WINDOWS_FOOTHOLD_USERNAME = os.environ.get("ROFIRED_WINDOWS_FOOTHOLD_USERNAME")
WINDOWS_FOOTHOLD_PASSWORD = os.environ.get("ROFIRED_WINDOWS_FOOTHOLD_PASSWORD")
FOOTHOLD_SSH_PORT = int(os.environ.get("ROFIRED_FOOTHOLD_SSH_PORT", "22"))

# Fixed, operator-vendored script paths -- never LLM-supplied content or a
# path (foothold_tool.py only ever uploads the ONE file living at one of
# these two fixed paths; there is no "script" parameter anywhere). Neither
# file ships with this project: PEASS-ng's license/distribution is upstream's
# to control, so the operator fetches the real, current linpeas.sh/winpeas.exe
# from https://github.com/peass-ng/PEASS-ng/releases and places it here
# themselves before the 'foothold' tool's templates can run at all --
# foothold_tool.py refuses with a clear message if the file is missing,
# the same "never guess, refuse and say why" posture as kerberos_tool.py's
# ad_domain check.
LINPEAS_SCRIPT_PATH = Path(
    os.environ.get("ROFIRED_LINPEAS_PATH", str(POLICY_DIR / "scripts" / "linpeas.sh"))
)
WINPEAS_SCRIPT_PATH = Path(
    os.environ.get("ROFIRED_WINPEAS_PATH", str(POLICY_DIR / "scripts" / "winpeas.exe"))
)

# --- hashcat (rofired/agents/tools/hashcat_tool.py) -------------------------
# Fixed, policy-controlled wordlist, never an LLM parameter -- same
# "never a free-form path, never LLM-chosen" posture as FFUF_WORDLIST_PATH
# above. Ships with a small, clearly-inadequate-for-real-use starter list
# (policy/wordlists/password_wordlist.txt); swap it for a real list (e.g.
# rockyou.txt) for anything beyond a smoke test -- see that file's own header.
HASHCAT_WORDLIST_PATH = Path(
    os.environ.get("ROFIRED_HASHCAT_WORDLIST", str(POLICY_DIR / "wordlists" / "password_wordlist.txt"))
)
# hashcat itself, never an LLM/arsenal parameter -- see hashcat_tool.py.
HASHCAT_BINARY = os.environ.get("ROFIRED_HASHCAT_BINARY", "hashcat")

# --- kerbrute userenum (rofired/agents/tools/kerbrute_tool.py) --------------
# Fixed, policy-controlled candidate-username wordlist -- same posture as
# FFUF_WORDLIST_PATH/HASHCAT_WORDLIST_PATH: the LLM only ever chooses to run
# the template, never which names it tries.
KERBRUTE_USERLIST_PATH = Path(
    os.environ.get("ROFIRED_KERBRUTE_USERLIST", str(POLICY_DIR / "wordlists" / "ad_usernames.txt"))
)
