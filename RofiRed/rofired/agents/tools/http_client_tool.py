"""In-process HTTP client for the VAmPI REST API -- the one tool in the
arsenal that is not a subprocess (ch.pdf 3.2: "client HTTP pour l'API
VAmPI"). GET/HEAD/OPTIONS are N0, state-changing verbs (POST/PUT/DELETE/
PATCH) are N2 per ch.pdf table 4 ("requêtes HTTP modifiant l'état").

Only a path is ever accepted from the LLM, never a host or a scheme: the
host:port always comes from the scope-resolved target, so there is no way
for a parameter to redirect the request off-target.
"""

from __future__ import annotations

import re
import time

from rofired.agents.policy_loader import ArsenalConfig
from rofired.agents.tools.base import MAX_CAPTURED_BYTES, ParameterError
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

try:
    import requests
except ImportError:  # pragma: no cover - exercised only when requests is absent
    requests = None  # type: ignore[assignment]

_PATH_RE = re.compile(r"^/[A-Za-z0-9/_\-.?=&%]*$")


def build_url(host: str, port: int, path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/"):
        raise ParameterError("path must start with '/'")

    parsed = urlsplit(path)

    if parsed.scheme or parsed.netloc:
        raise ParameterError("path must not contain a scheme or host")

    # Validate the actual URL path, not the query string.
    if not _PATH_RE.match(parsed.path):
        raise ParameterError(f"path contains unsafe URL characters: {parsed.path!r}")

    if any(part in (".", "..") for part in parsed.path.split("/")):
        raise ParameterError("Path traversal is not allowed")

    # Preserve query parameter values while encoding them correctly.
    query = urlencode(parse_qsl(parsed.query, keep_blank_values=True))

    return urlunsplit(("http", f"{host}:{port}", parsed.path, query, ""))


def run(
    arsenal: ArsenalConfig, template_name: str, host: str, port: int, parameters: dict
):
    """Returns a base.ToolResult-shaped object so the rest of the pipeline
    (memory, reporting) can treat it like any other tool run."""
    from rofired.agents.tools.base import (
        ToolResult,
    )  # local import to avoid cycle at module load

    if requests is None:
        raise RuntimeError(
            "the 'requests' package is required for http_client; pip install requests"
        )

    template = arsenal.template("http_client", template_name)
    unknown = set(parameters) - {"path", "json_body"}
    if unknown:
        raise ParameterError(f"http_client: unknown parameter(s) {sorted(unknown)}")

    path = parameters.get("path", "/")
    url = build_url(host, port, path)
    method = template.method or "GET"

    start = time.monotonic()
    try:
        resp = requests.request(
            method,
            url,
            json=parameters.get("json_body"),
            timeout=template.timeout_seconds or 30,
        )
        duration = time.monotonic() - start
        body = resp.text[:MAX_CAPTURED_BYTES]
        stdout = (
            f"HTTP {method} {url}\n"
            f"status: {resp.status_code}\n"
            f"headers: {dict(resp.headers)}\n\n{body}"
        )
        return ToolResult(
            tool="http_client",
            template=template_name,
            argv=None,
            returncode=0,
            stdout=stdout,
            stderr="",
            timed_out=False,
            duration_seconds=duration,
            truncated=len(resp.text) > MAX_CAPTURED_BYTES,
        )
    except requests.exceptions.Timeout:
        duration = time.monotonic() - start
        return ToolResult(
            tool="http_client",
            template=template_name,
            argv=None,
            returncode=None,
            stdout="",
            stderr=f"request to {url} timed out after {template.timeout_seconds}s",
            timed_out=True,
            duration_seconds=duration,
        )
    except requests.exceptions.RequestException as exc:
        duration = time.monotonic() - start
        return ToolResult(
            tool="http_client",
            template=template_name,
            argv=None,
            returncode=None,
            stdout="",
            stderr=f"request to {url} failed: {exc}",
            timed_out=False,
            duration_seconds=duration,
        )
