# SPDX-License-Identifier: Apache-2.0
"""Configuration, read from the environment on every call so tests can change it.

    APP_SCANNER_SIGNING_SECRET_FILE  the secret core signs calls with (required)
    APP_SCANNER_API_TOKEN_FILE       this plugin's token for core's plugin service API (required)
    APP_SCANNER_CORE_URL             core's BackEnd on the Compose network (default http://aftercare:8000)
    APP_SCANNER_DATA_DIR             the store and per-run work folders   (default /data)
    APP_SCANNER_SCANNERS_DIR         where scanner plugins are installed  (default /app/scanners)
    APP_SCANNER_PLUGINS              which scanner plugins to load        (default trivy,nuclei,zap,opengrep)
    APP_SCANNER_ROOT_1 … _3          folders on this computer that code scans may read, as
                                     you'd type them (C:\\Users\\me\\code, /home/me/code).
                                     Each is mounted read-only at /roots/1 … /roots/3.
    APP_SCANNER_DENY_HOST_PORTS      ports on this computer scanners must never touch
                                     (default 8000,8501,8080: App Aftercare's own)
    APP_SCANNER_CONCURRENCY          scans at once                        (default 1, at most 4)
    APP_SCANNER_QUEUE_LIMIT          scans waiting at most                (default 20)
    APP_SCANNER_MAX_RUN_MINUTES      longest a scan may run, unless its scanner says
                                     less or more                         (default 15)
    APP_SCANNER_TARGET_NETWORK       the Docker network scan containers join
                                     (default aftercare-app-scanner-targets)
    APP_SCANNER_REPORT_DAYS          how long raw reports are kept        (default 7)
    DOCKER_HOST                      the Docker socket proxy (tcp://app-scanner-docker:2375)
    TZ                               the time zone schedules run in       (default UTC)
"""

import os
from pathlib import Path

ROOT_SLOTS = (1, 2, 3)
DEFAULT_DENY_PORTS = "8000,8501,8080"


def _int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        return default
    return value if low <= value <= high else default


def _read(name: str) -> bytes:
    with open(os.environ[name], "rb") as f:
        return f.read().strip()


def signing_secret() -> bytes:
    return _read("APP_SCANNER_SIGNING_SECRET_FILE")


def api_token() -> str:
    return _read("APP_SCANNER_API_TOKEN_FILE").decode()


def core_url() -> str:
    return os.environ.get("APP_SCANNER_CORE_URL", "http://aftercare:8000").rstrip("/")


def data_dir() -> Path:
    return Path(os.environ.get("APP_SCANNER_DATA_DIR", "/data"))


def work_dir() -> Path:
    return data_dir() / "work"


def scanners_dir() -> Path:
    return Path(os.environ.get("APP_SCANNER_SCANNERS_DIR", "/app/scanners"))


def enabled_scanners() -> list:
    raw = os.environ.get("APP_SCANNER_PLUGINS", "trivy,nuclei,zap,opengrep")
    return [s.strip() for s in raw.split(",") if s.strip()]


def roots() -> dict:
    """{slot: (host path as configured, mount point inside this container)} for set roots."""
    out = {}
    for slot in ROOT_SLOTS:
        configured = os.environ.get(f"APP_SCANNER_ROOT_{slot}", "").strip()
        if configured:
            out[slot] = (configured, os.environ.get(f"APP_SCANNER_ROOT_{slot}_MOUNT", f"/roots/{slot}"))
    return out


def deny_host_ports() -> set:
    ports = set()
    for part in os.environ.get("APP_SCANNER_DENY_HOST_PORTS", DEFAULT_DENY_PORTS).split(","):
        part = part.strip()
        if part.isdigit():
            ports.add(int(part))
    return ports


def concurrency() -> int:
    return _int("APP_SCANNER_CONCURRENCY", 1, 1, 4)


def queue_limit() -> int:
    return _int("APP_SCANNER_QUEUE_LIMIT", 20, 1, 200)


def max_run_seconds() -> int:
    return _int("APP_SCANNER_MAX_RUN_MINUTES", 15, 1, 180) * 60


def target_network() -> str:
    return os.environ.get("APP_SCANNER_TARGET_NETWORK", "aftercare-app-scanner-targets")


def report_days() -> int:
    return _int("APP_SCANNER_REPORT_DAYS", 7, 1, 90)


def timezone_name() -> str:
    return os.environ.get("TZ", "").strip() or "UTC"
