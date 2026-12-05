from __future__ import annotations

import json
import sqlite3
import threading
import time
import requests
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from rofired.agents import config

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


def _db(path: Path = config.CVE_CACHE_PATH) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS cve_cache (
            cache_key TEXT PRIMARY KEY,
            result_json TEXT NOT NULL,
            cached_at REAL NOT NULL
        )"""
    )
    return conn


def _cache_key(
    product: Optional[str], version: Optional[str], cve_id: Optional[str]
) -> str:
    if cve_id:
        return f"cve:{cve_id.strip().upper()}"
    return f"prod:{(product or '').strip().lower()}:{(version or '').strip().lower()}"


def _rate_limit_wait() -> Optional[float]:
    global _last_call_time
    with _last_call_lock:
        elapsed = time.monotonic() - _last_call_time
        if elapsed < config.NVD_MIN_SECONDS_BETWEEN_CALLS:
            return config.NVD_MIN_SECONDS_BETWEEN_CALLS - elapsed
        _last_call_time = time.monotonic()
        return None


def lookup(
    product: Optional[str] = None,
    version: Optional[str] = None,
    cve_id: Optional[str] = None,
) -> CveResult:
    if not cve_id and not product:
        return CveResult(
            None,
            None,
            None,
            None,
            None,
            0,
            False,
            datetime.now(timezone.utc).isoformat(),
            status="error",
            error="cve_lookup requires either cve_id or product(+version)",
        )

    key = _cache_key(product, version, cve_id)
    conn = _db()
    try:
        row = conn.execute(
            "SELECT result_json, cached_at FROM cve_cache WHERE cache_key = ?", (key,)
        ).fetchone()
        if row:
            result_json, cached_at = row
            if time.time() - cached_at < config.CVE_CACHE_TTL_SECONDS:
                data = json.loads(result_json)
                data["from_cache"] = True
                return CveResult(**data)

        wait = _rate_limit_wait()
        if wait is not None:
            return CveResult(
                cve_id,
                None,
                None,
                None,
                None,
                0,
                False,
                datetime.now(timezone.utc).isoformat(),
                status="rate_limited",
                error=f"wait ~{wait:.1f}s before retrying; plan a different action meanwhile",
            )

        if requests is None:
            return CveResult(
                cve_id,
                None,
                None,
                None,
                None,
                0,
                False,
                datetime.now(timezone.utc).isoformat(),
                status="error",
                error="the 'requests' package is required for cve_lookup",
            )

        params = (
            {"cveId": cve_id}
            if cve_id
            else {"keywordSearch": f"{product} {version or ''}".strip()}
        )
        try:
            resp = requests.get(config.NVD_API_BASE, params=params, timeout=20)
        except requests.exceptions.RequestException as exc:
            return CveResult(
                cve_id,
                None,
                None,
                None,
                None,
                0,
                False,
                datetime.now(timezone.utc).isoformat(),
                status="error",
                error=str(exc),
            )

        if resp.status_code == 429:
            return CveResult(
                cve_id,
                None,
                None,
                None,
                None,
                0,
                False,
                datetime.now(timezone.utc).isoformat(),
                status="rate_limited",
                error="NVD returned 429; do not retry immediately",
            )
        if resp.status_code != 200:
            return CveResult(
                cve_id,
                None,
                None,
                None,
                None,
                0,
                False,
                datetime.now(timezone.utc).isoformat(),
                status="error",
                error=f"NVD returned HTTP {resp.status_code}",
            )

        payload = resp.json()
        vulns = payload.get("vulnerabilities", [])
        if not vulns:
            result = CveResult(
                cve_id,
                None,
                None,
                None,
                None,
                0,
                False,
                datetime.now(timezone.utc).isoformat(),
                status="not_found",
            )
        else:
            cve = vulns[0]["cve"]
            descriptions = cve.get("descriptions", [])
            desc_en = next(
                (d["value"] for d in descriptions if d.get("lang") == "en"), None
            )
            metrics = cve.get("metrics", {})
            score = vector = None
            for key_name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if key_name in metrics and metrics[key_name]:
                    cvss_data = metrics[key_name][0]["cvssData"]
                    score = cvss_data.get("baseScore")
                    vector = cvss_data.get("vectorString")
                    break
            result = CveResult(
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

        conn.execute(
            "INSERT OR REPLACE INTO cve_cache (cache_key, result_json, cached_at) VALUES (?, ?, ?)",
            (key, json.dumps(result.__dict__), time.time()),
        )
        conn.commit()
        return result
    finally:
        conn.close()
