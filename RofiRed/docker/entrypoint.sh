#!/usr/bin/env bash
# Container entrypoint: refuse to start on a failed integrity check, wait for
# Ollama, make sure the configured model is pulled, then hand off to either
# the operator CLI or the dashboard server, depending on the first argument
# given to `docker run`/`docker compose run` (see Dockerfile's CMD for the
# default, and docker-compose.yml's `rofired-dashboard` service).
#
#   docker run ... rofired --targets vampi --operator soufiane   # CLI (default)
#   docker run ... rofired serve                                 # dashboard, port 8000
set -euo pipefail
cd /app

if [ "${1:-}" = "serve" ]; then
	MODE="serve"
	shift
else
	MODE="cli"
fi

echo "== RofiRed: verifying policy integrity (scripts/VerifyPolicy.sh) =="
if ! bash scripts/VerifyPolicy.sh; then
	echo "FATAL: policy integrity check failed -- refusing to start." >&2
	echo "If you edited policy/*.json or policy/MissionPolicy.md, regenerate the" >&2
	echo "manifest first: python3 scripts/generate_manifest.py" >&2
	exit 1
fi

mkdir -p "$(dirname "${ROFIRED_DB_PATH:-/app/data/rofired.sqlite3}")"

if [ -n "${ROFIRED_OLLAMA_HOST:-}" ]; then
	if [ "$MODE" = "cli" ]; then
		# The CLI's only job this invocation is to run one mission right
		# now, so it's worth blocking startup on Ollama being reachable --
		# there's nothing useful to do without it.
		echo "== RofiRed: waiting for Ollama at ${ROFIRED_OLLAMA_HOST} =="
		tries=0
		until curl -fsS "${ROFIRED_OLLAMA_HOST}/api/tags" >/dev/null 2>&1; do
			tries=$((tries + 1))
			if [ "$tries" -ge 60 ]; then
				echo "FATAL: Ollama not reachable at ${ROFIRED_OLLAMA_HOST} after 60s." >&2
				echo "Is the 'ollama' service up? (docker compose ps / docker compose logs ollama)" >&2
				exit 1
			fi
			sleep 1
		done
	else
		# The dashboard is a long-running service an operator may open just
		# to browse past missions/findings/reports -- don't block it from
		# starting on Ollama being up; a mission started while it's down
		# will simply fail after its retry budget (MissionPolicy.md section
		# 11), visibly, in the Chat tab, rather than refusing to serve the
		# UI at all.
		if ! curl -fsS "${ROFIRED_OLLAMA_HOST}/api/tags" >/dev/null 2>&1; then
			echo "WARNING: Ollama not reachable yet at ${ROFIRED_OLLAMA_HOST} -- the dashboard" >&2
			echo "will still start, but any mission started before it comes up will fail." >&2
		fi
	fi

	model="${ROFIRED_OLLAMA_MODEL:-qwen3:8b}"
	echo "== RofiRed: ensuring model '${model}' is pulled (fast no-op if already present) =="
	if ! curl -fsS -X POST "${ROFIRED_OLLAMA_HOST}/api/pull" -d "{\"name\": \"${model}\", \"stream\": false}" >/dev/null; then
		echo "WARNING: could not auto-pull '${model}'. Pull it manually, e.g.:" >&2
		echo "    docker compose exec ollama ollama pull ${model}" >&2
	fi
fi

if [ "$MODE" = "serve" ]; then
	echo "== RofiRed: starting the dashboard on :${ROFIRED_SERVER_PORT:-8000} =="
	echo "   N2 approvals are answered from the Chat tab in the browser, not this terminal."
	exec python3 -m rofired.server
fi

echo "== RofiRed: starting the operator CLI =="
echo "   N2 actions need a human at this terminal to approve/refuse/modify them --"
echo "   if this container isn't attached interactively (-it), every N2 action will"
echo "   be auto-refused on a timeout, per MissionPolicy.md section 8."
exec python3 -m rofired.agents.cli "$@"
