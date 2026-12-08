from __future__ import annotations

import os
from pathlib import Path

# Filesystem layout and small runtime knobs.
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

STORE_DB_PATH = Path(
    os.environ.get("ROFIRED_DB_PATH", str(DATA_DIR / "rofired.sqlite3"))
)
CVE_CACHE_PATH = Path(
    os.environ.get("ROFIRED_CVE_CACHE", str(DATA_DIR / "cve_cache.sqlite3"))
)

# LLM
OLLAMA_HOST = os.environ.get("ROFIRED_OLLAMA_HOST")
OLLAMA_MODEL = os.environ.get("ROFIRED_OLLAMA_MODEL")
LLM_TEMPERATURE = os.environ.get("ROFIRED_LLM_TEMPERATURE")
LLM_MAX_RETRIES = os.environ.get("ROFIRED_LLM_MAX_RETRIES")
LLM_REQUEST_TIMEOUT_SECONDS = os.environ.get("ROFIRED_LLM_TIMEOUT")

# cve_lookup / NVD
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_MIN_SECONDS_BETWEEN_CALLS = os.environ.get("ROFIRED_NVD_MIN_INTERVAL")
CVE_CACHE_TTL_SECONDS = os.environ.get("ROFIRED_CVE_CACHE_TTL")

# Mission loop
MAX_MISSION_ITERATIONS = os.environ.get("ROFIRED_MAX_ITERATIONS")
