# SPDX-License-Identifier: Apache-2.0
#
# The Claude Code plugin's image. Build it on your own machine (the Compose override
# does: docker compose up --build). Don't publish it.
#
# Why built locally: Claude Code is Anthropic's software under Anthropic's terms. This
# image downloads it from Anthropic at build time, on the machine of the person who
# will use it. Nobody redistributes it, and this repository contains none of it.
FROM python:3.12-slim

# Pinned: runner.py's flags were checked against this version's `claude --help`.
# Re-check them when bumping it.
#
# Never lower it (PERS-10). The sign-in isn't in this image: it's in ./data/claude-code
# (or the computer's Claude Code folder), so a rebuild keeps it. But a sign-in written by
# a newer Claude Code may not be readable by an older one, and then everyone would have
# to sign in again. For the same reason, this image declares no VOLUME and writes
# nothing under /data.
ARG CLAUDE_CODE_VERSION=2.1.220

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_CACHE_DIR=/tmp/uv-cache

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.12.23 /uv /usr/local/bin/uv

# UID 1000, like core's image, so files in ./data are owned the same way.
RUN useradd --create-home --uid 1000 --shell /bin/bash app \
    && mkdir -p /app /data && chown app:app /app /data
USER app
ENV HOME=/home/app PATH=/home/app/.local/bin:$PATH

# Anthropic's native installer, at the pinned version. It installs to ~/.local/bin.
RUN curl -fsSL https://claude.ai/install.sh | bash -s "${CLAUDE_CODE_VERSION}" \
    && claude --version

WORKDIR /app
COPY --chown=app:app pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-cache
COPY --chown=app:app src ./src

EXPOSE 8080
CMD ["uv", "run", "--no-sync", "uvicorn", "app:app", "--app-dir", "src", "--host", "0.0.0.0", "--port", "8080"]
