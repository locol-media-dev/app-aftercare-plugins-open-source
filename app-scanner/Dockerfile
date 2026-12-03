# SPDX-License-Identifier: Apache-2.0
#
# The app-scanner framework's image, with the scanner plugins it loads (PERS-02).
# Build context: this repository's root, so the scanner folders next to app-scanner/
# can be copied in. The Compose override does that:
#   build: { context: ${APP_SCANNER_REPO_DIR:-./plugins}, dockerfile: app-scanner/Dockerfile }
#
# No scanner runs in this image. Each scan runs in its own container, from the
# scanner's own pinned image, started through the Docker socket proxy.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_CACHE_DIR=/tmp/uv-cache

COPY --from=ghcr.io/astral-sh/uv:0.12.23 /uv /usr/local/bin/uv

# UID 1000, like core's image, so files in ./data are owned the same way.
RUN useradd --create-home --uid 1000 --shell /bin/bash app \
    && mkdir -p /app/scanners /data /roots/1 /roots/2 /roots/3 \
    && chown -R app:app /app /data
USER app

WORKDIR /app
COPY --chown=app:app app-scanner/pyproject.toml app-scanner/uv.lock app-scanner/README.md ./
RUN uv sync --frozen --no-dev --no-cache
COPY --chown=app:app app-scanner/src ./src
# The scanner plugins. Which of them load is APP_SCANNER_PLUGINS at run time.
COPY --chown=app:app app-scanner-trivy ./scanners/app-scanner-trivy
COPY --chown=app:app app-scanner-nuclei ./scanners/app-scanner-nuclei
COPY --chown=app:app app-scanner-zap ./scanners/app-scanner-zap
COPY --chown=app:app app-scanner-opengrep ./scanners/app-scanner-opengrep

EXPOSE 8080
CMD ["uv", "run", "--no-sync", "uvicorn", "app:app", "--app-dir", "src", "--host", "0.0.0.0", "--port", "8080"]
