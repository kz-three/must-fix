# must-fix image: Python, the Trivy client (same pinned release as the server) and Claude Code
# (used only by the scheduler, and only when a Claude credential is configured).

FROM ghcr.io/aquasecurity/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb AS trivy

# Claude Code, installed with npm in the official Node image of the same Debian release. The npm
# package's install step puts a self-contained native program in place of bin/claude.exe; only that
# program is copied into the image, because it doesn't need Node to run.

FROM node:22-trixie-slim@sha256:f0960f8dc047f358e3fb428f36ccba21732194fa5f0cac849f401e63e62fb9e6 AS claude
ARG CLAUDE_CODE_VERSION=2.1.326
RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}"

# The base is Python's official image: Debian 13 with Python 3.15, whose ssl module can select the
# post-quantum key exchange tls.py uses (SSLContext.set_groups). Debian's OpenSSL, which serves the
# HTTPS ports, is upgraded at build to its latest release, so its fixes don't wait for a newer Python
# image.

FROM python:3.15-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
ARG MCP_SDK_VERSION=2.3.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends --only-upgrade libssl3t64 openssl \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir "mcp==${MCP_SDK_VERSION}"
COPY --from=claude /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe /usr/local/bin/claude
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY . /app
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp/home \
    TRIVY_CACHE_DIR=/tmp/trivy-cache \
    DISABLE_AUTOUPDATER=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
