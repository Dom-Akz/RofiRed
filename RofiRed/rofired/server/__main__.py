"""`python -m rofired.server` -- launches the dashboard with uvicorn.

Host/port/reload are env-overridable (ROFIRED_SERVER_HOST/PORT/RELOAD) for
consistency with the rest of the project's config knobs
(rofired/agents/config.py), rather than adding a second argparse surface
next to rofired/agents/cli.py's.
"""
from __future__ import annotations

import os

import uvicorn


def main() -> None:
    host = os.environ.get("ROFIRED_SERVER_HOST", "0.0.0.0")
    port = int(os.environ.get("ROFIRED_SERVER_PORT", "8000"))
    reload = os.environ.get("ROFIRED_SERVER_RELOAD", "false").lower() in ("1", "true", "yes")
    uvicorn.run("rofired.server.app:app", host=host, port=port, reload=reload)


if __name__ == "__main__":
    main()
