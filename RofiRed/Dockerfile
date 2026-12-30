# RofiRed agent container (PFA 5CIR, EMSI). Runs the LangGraph agent + operator
# CLI; it does NOT run the lab targets (VAmPI/Metasploitable2/GOAD-Mini -- those
# are VMs per ch.pdf 3.2) or, by default, Ollama (see docker-compose.yml).
#
# Build:   docker build -t rofired .
# CLI run: docker run --rm -it --network host \
#             -e ROFIRED_OLLAMA_HOST=http://localhost:11434 \
#             -v "$(pwd)/data:/app/data" \
#             rofired --targets vampi --operator soufiane
# Dashboard: docker run --rm -p 8000:8000 --network host \
#             -e ROFIRED_OLLAMA_HOST=http://localhost:11434 \
#             -v "$(pwd)/data:/app/data" \
#             rofired serve
# Or, with Ollama containerized too: docker compose run --rm rofired --targets vampi
#                                     docker compose up rofired-dashboard
#
# -it and --network host matter for the CLI: N2 approval prompts need a
# real terminal (see docker/entrypoint.sh), and the lab VMs usually live on
# whatever host-only/internal network your hypervisor created on the
# Docker host -- this container can only reach them the same way the host
# does. The dashboard (rofired/server, rofired/dashboard) answers N2
# prompts from its Chat tab in the browser instead, so it needs -p/ports
# published rather than -it, but still needs the same network access to
# reach the lab VMs.

ARG PYTHON_VERSION=3.12-slim-trixie
FROM python:${PYTHON_VERSION}

LABEL description="AI-driven autonomous penetration testing agent -- lab-only, see policy/MissionPolicy.md"

# nmap/whatweb/nikto: the cahier des charges' mandated tools (ch.pdf 3.2).
# ffuf: content/endpoint-discovery fuzzer (rofired/agents/tools/ffuf_tool.py,
# arsenal.json's "ffuf" -- read-only exception, same category as the three
# above, see arsenal.json's own _README). Debian Bookworm ships ffuf 1.1.0,
# which predates the -rate option used by the policy templates. Debian Trixie
# ships ffuf 2.1.0, matching policy/arsenal.json's minimum version.
# ca-certificates/curl: NVD's HTTPS API (cve_lookup, the only outbound
# Internet access this agent is allowed -- MissionPolicy.md/ch.pdf 4.2) and
# this image's own entrypoint health-checks. git: only to fetch nikto below.
#
# nikto itself is NOT an apt package on Debian (bookworm's repos don't
# carry it at all -- "E: Unable to locate package nikto"; it's packaged on
# Kali/Ubuntu, not Debian). It's a plain Perl script with no build step, so
# it's fetched straight from its upstream GitHub repo instead and symlinked
# onto PATH; perl itself is already part of Debian's base image.
# libnet-ssleay-perl is nikto's only real dependency (SSL/HTTPS target
# support) -- without it nikto still runs, just without https scanning.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        whatweb \
        ffuf \
        perl \
        libnet-ssleay-perl \
        ca-certificates \
        curl \
        git \
        jq \
        build-essential \
    && ffuf_version="$(ffuf -V 2>&1 | sed -nE 's/.*([0-9]+\.[0-9]+\.[0-9]+).*/\1/p' | head -n 1)" \
    && dpkg --compare-versions "$ffuf_version" ge "2.1.0" \
    && echo "ffuf ${ffuf_version} satisfies the required minimum version 2.1.0" \
    && rm -rf /var/lib/apt/lists/* \
    && git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto \
    && ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto \
    && chmod +x /opt/nikto/program/nikto.pl

WORKDIR /app

# Python deps first for layer caching.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Impacket (GetNPUsers.py/GetUserSPNs.py -- rofired/agents/tools/kerberos_tool.py).
# This is the non-read-only addition that is PENDING the encadrant's sign-off
# (see README_AGENTS.md's "Kerberos addition" section) -- the binaries being
# present doesn't bypass that: guardrails.py/config.py's foothold-credential
# gate still blocks kerberoast until an operator explicitly configures and
# approves it at runtime. Build with --build-arg WITH_IMPACKET=false to leave
# it out of the image entirely while that approval is pending.
ARG WITH_IMPACKET=true
RUN if [ "$WITH_IMPACKET" = "true" ]; then pip install --no-cache-dir impacket; fi

# Second, larger round of non-read-only additions -- all PENDING the
# encadrant's sign-off (see README_AGENTS.md's sections for each), same
# status as the Impacket block above but for: foothold_tool.py (LinPEAS/
# WinPEAS over SSH -- arguably the heaviest single addition in this round,
# real remote code execution on a target), credential_probe_tool.py
# (hydra/kerbrute single-credential checks), hashcat_tool.py. One switch
# for the whole bundle rather than one ARG per tool, since all of it is
# gated on the SAME sign-off decision today; split it into separate ARGs
# later if the supervisor approves some of these before others.
# hydra/hashcat/sqlmap are Debian packages; kerbrute is not (same situation
# nikto was in above) -- a single pinned Linux amd64 release binary is
# fetched from its upstream GitHub releases instead, same "no build step,
# no checksum pin, confirm/update yourself before relying on it in a real
# campaign" bar as the nikto fetch above, not a stricter one.
ARG WITH_OFFENSIVE_EXTRAS=true
RUN if [ "$WITH_OFFENSIVE_EXTRAS" = "true" ]; then \
        apt-get update && apt-get install -y --no-install-recommends \
            hydra \
            hashcat \
            sqlmap \
        && rm -rf /var/lib/apt/lists/* \
        && curl -fsSL -o /usr/local/bin/kerbrute \
            https://github.com/ropnop/kerbrute/releases/download/v1.0.3/kerbrute_linux_amd64 \
        && chmod +x /usr/local/bin/kerbrute \
        && pip install --no-cache-dir paramiko; \
    fi

COPY . .
RUN chmod +x scripts/VerifyPolicy.sh docker/entrypoint.sh \
    && mkdir -p /app/data

# Deliberately runs as root (the default): /app/data is usually a bind mount
# from the host (docker-compose.yml), and a host-created directory is
# root-owned by default -- a non-root user here would just fail to write
# rofired.sqlite3 on first run. This isn't a privilege nmap/whatweb/nikto
# need (nmap falls back to an unprivileged TCP connect scan without
# CAP_NET_RAW anyway); it's purely to avoid that bind-mount footgun. If you'd
# rather drop privileges, add a non-root USER here *and* either
# `chmod 777 ./data` on the host before first run, or let Docker create a
# named volume instead of a bind mount.

ENV ROFIRED_PROJECT_ROOT=/app \
    ROFIRED_DB_PATH=/app/data/rofired.sqlite3 \
    ROFIRED_OLLAMA_HOST=http://ollama:11434 \
    ROFIRED_OLLAMA_MODEL=qwen3:8b \
    ROFIRED_SERVER_HOST=0.0.0.0 \
    ROFIRED_SERVER_PORT=8000 \
    PYTHONUNBUFFERED=1

VOLUME ["/app/data"]
# Only used by `rofired serve` (the dashboard); ignored by the CLI mode.
EXPOSE 8000

ENTRYPOINT ["docker/entrypoint.sh"]
# Default target; override with: docker run ... rofired --targets goad_mini --operator <name>
CMD ["--targets", "vampi", "--operator", "operator"]
