"""Read-only, runtime-mediated NVD lookup (MissionPolicy.md 6.5). Level N0.
The only tool allowed to reach the Internet, and only this one fixed
address. The LLM never chooses the address and never sees raw target data
go out: only a product name+version, or a CVE id, are accepted as input.

Caching lives in the mission Store now (`Store.cached_cve`/`cache_cve`,
rofired/db/store.py), not in a second sqlite file here -- graph.py checks
the store before calling `lookup()` and writes the result back after.
This module only does the rate-limited NVD HTTP call itself.
"""
from __future__ import annotations

import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Optional

from rofired.agents import config

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None  # type: ignore[assignment]

_last_call_lock = threading.Lock()
_last_call_time = 0.0


@dataclass
class CveResult:
    cve_id: Optional[str]
    description: Optional[str]
    cvss_score: Optional[float]
    cvss_vector: Optional[str]
    published: Optional[str]
    reference_count: int
    from_cache: bool
    looked_up_at: str
    status: str  # "ok" | "not_found" | "rate_limited" | "error"
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict, from_cache: bool = True) -> "CveResult":
        return cls(**{**data, "from_cache": from_cache})


def cache_key(product: Optional[str] = None, version: Optional[str] = None, cve_id: Optional[str] = None) -> str:
    if cve_id:
        return f"cve:{cve_id.strip().upper()}"
    return f"prod:{(product or '').strip().lower()}:{(version or '').strip().lower()}"


def _rate_limit_wait() -> Optional[float]:
    """Returns seconds to wait if calling now would violate the configured
    minimum interval, else None (clear to call)."""
    global _last_call_time
    with _last_call_lock:
        elapsed = time.monotonic() - _last_call_time
        if elapsed < config.NVD_MIN_SECONDS_BETWEEN_CALLS:
            return config.NVD_MIN_SECONDS_BETWEEN_CALLS - elapsed
        _last_call_time = time.monotonic()
        return None


def lookup(product: Optional[str] = None, version: Optional[str] = None, cve_id: Optional[str] = None) -> CveResult:
    """Always hits NVD (subject to rate limiting) -- the caller (graph.py)
    is responsible for checking the Store's cache first and only calling
    this when there is no fresh cached entry."""
    if not cve_id and not product:
        return CveResult(
            None, None, None, None, None, 0, False,
            datetime.now(timezone.utc).isoformat(), status="error",
            error="cve_lookup requires either cve_id or product(+version)",
        )

    wait = _rate_limit_wait()
    if wait is not None:
        return CveResult(
            cve_id, None, None, None, None, 0, False,
            datetime.now(timezone.utc).isoformat(), status="rate_limited",
            error=f"wait ~{wait:.1f}s before retrying; plan a different action meanwhile",
        )

    if requests is None:
        return CveResult(
            cve_id, None, None, None, None, 0, False,
            datetime.now(timezone.utc).isoformat(), status="error",
            error="the 'requests' package is required for cve_lookup",
        )

    params = {"cveId": cve_id} if cve_id else {"keywordSearch": f"{product} {version or ''}".strip()}
    try:
        resp = requests.get(config.NVD_API_BASE, params=params, timeout=20)
    except requests.exceptions.RequestException as exc:
        return CveResult(
            cve_id, None, None, None, None, 0, False,
            datetime.now(timezone.utc).isoformat(), status="error", error=str(exc),
        )

    if resp.status_code == 429:
        return CveResult(
            cve_id, None, None, None, None, 0, False,
            datetime.now(timezone.utc).isoformat(), status="rate_limited",
            error="NVD returned 429; do not retry immediately",
        )
    if resp.status_code != 200:
        return CveResult(
            cve_id, None, None, None, None, 0, False,
            datetime.now(timezone.utc).isoformat(), status="error",
            error=f"NVD returned HTTP {resp.status_code}",
        )

    payload = resp.json()
    vulns = payload.get("vulnerabilities", [])
    if not vulns:
        return CveResult(
            cve_id, None, None, None, None, 0, False,
            datetime.now(timezone.utc).isoformat(), status="not_found",
        )

    cve = vulns[0]["cve"]
    descriptions = cve.get("descriptions", [])
    desc_en = next((d["value"] for d in descriptions if d.get("lang") == "en"), None)
    metrics = cve.get("metrics", {})
    score = vector = None
    for key_name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key_name in metrics and metrics[key_name]:
            cvss_data = metrics[key_name][0]["cvssData"]
            score = cvss_data.get("baseScore")
            vector = cvss_data.get("vectorString")
            break

    return CveResult(
        cve_id=cve.get("id"),
        description=desc_en,
        cvss_score=score,
        cvss_vector=vector,
        published=cve.get("published"),
        reference_count=len(cve.get("references", [])),
        from_cache=False,
        looked_up_at=datetime.now(timezone.utc).isoformat(),
        status="ok",
    )
