# SPDX-License-Identifier: Apache-2.0
"""The framework's own small SQLite store: data/app-scanner/store.sqlite.

What's in it, and what isn't:
- in_flight: the run ids queued or running, so a restart can tell core those runs were
  interrupted. Ids only: a run's target (the app's folder, its addresses) is held in
  memory for the run and never written here.
- timers: (user, app, scanner) -> schedule and when it's next due. Ids and times.
- meta: small per-scanner facts, e.g. when a scanner's checks were last updated.
- seen: delivery ids of async events, so a retried delivery is handled once.
- durations: how long recent successful scans took, per scanner and per "kind" (a short
  hash of the run's settings), for the estimated progress bar. Seconds and a hash only:
  the settings themselves aren't recoverable from it.

No secrets, no answers, no paths, no addresses.
"""

import json
import sqlite3
import threading
import time
from typing import Optional

import settings

_lock = threading.Lock()
SEEN_KEEP_SECONDS = 7 * 24 * 3600


def _connect() -> sqlite3.Connection:
    settings.data_dir().mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(settings.data_dir() / "store.sqlite", timeout=5)
    conn.execute("CREATE TABLE IF NOT EXISTS in_flight (run_id TEXT PRIMARY KEY, scanner TEXT NOT NULL, "
                 "state TEXT NOT NULL, created_at REAL NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS timers (user_id TEXT NOT NULL, app_id TEXT NOT NULL, "
                 "scanner TEXT NOT NULL, schedule TEXT NOT NULL, next_due REAL NOT NULL, "
                 "PRIMARY KEY (user_id, app_id, scanner))")
    conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS seen (delivery_id TEXT PRIMARY KEY, at REAL NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS durations (scanner TEXT NOT NULL, kind TEXT NOT NULL, "
                 "seconds REAL NOT NULL, at REAL NOT NULL)")
    return conn


def _run(sql: str, params=(), fetch: bool = False):
    with _lock:
        conn = _connect()
        try:
            cursor = conn.execute(sql, params)
            rows = cursor.fetchall() if fetch else None
            conn.commit()
            return rows
        finally:
            conn.close()


# ---- in flight ------------------------------------------------------------------

def add_in_flight(run_id: str, scanner: str) -> None:
    _run("INSERT OR REPLACE INTO in_flight (run_id, scanner, state, created_at) VALUES (?, ?, 'queued', ?)",
         (run_id, scanner, time.time()))


def mark_running(run_id: str) -> None:
    _run("UPDATE in_flight SET state = 'running' WHERE run_id = ?", (run_id,))


def remove_in_flight(run_id: str) -> None:
    _run("DELETE FROM in_flight WHERE run_id = ?", (run_id,))


def take_interrupted() -> list:
    """Run ids left over from before a restart, cleared as they're returned."""
    rows = _run("SELECT run_id FROM in_flight", fetch=True)
    _run("DELETE FROM in_flight")
    return [r[0] for r in rows]


# ---- timers ---------------------------------------------------------------------

def put_timer(user_id: str, app_id: str, scanner: str, schedule: dict, next_due: float) -> None:
    _run("INSERT INTO timers (user_id, app_id, scanner, schedule, next_due) VALUES (?, ?, ?, ?, ?) "
         "ON CONFLICT(user_id, app_id, scanner) DO UPDATE SET schedule = excluded.schedule, "
         "next_due = excluded.next_due", (user_id, app_id, scanner, json.dumps(schedule, sort_keys=True), next_due))


def get_timer(user_id: str, app_id: str, scanner: str) -> Optional[dict]:
    rows = _run("SELECT schedule, next_due FROM timers WHERE user_id = ? AND app_id = ? AND scanner = ?",
                (user_id, app_id, scanner), fetch=True)
    return {"schedule": json.loads(rows[0][0]), "next_due": rows[0][1]} if rows else None


def delete_timer(user_id: str, app_id: str, scanner: Optional[str] = None) -> None:
    if scanner is None:
        _run("DELETE FROM timers WHERE user_id = ? AND app_id = ?", (user_id, app_id))
    else:
        _run("DELETE FROM timers WHERE user_id = ? AND app_id = ? AND scanner = ?", (user_id, app_id, scanner))


def all_timers() -> list:
    rows = _run("SELECT user_id, app_id, scanner, schedule, next_due FROM timers ORDER BY next_due", fetch=True)
    return [{"user_id": r[0], "app_id": r[1], "scanner": r[2], "schedule": json.loads(r[3]), "next_due": r[4]}
            for r in rows]


def due_timers(now: float) -> list:
    return [t for t in all_timers() if t["next_due"] <= now]


# ---- durations ----------------------------------------------------------------------

DURATIONS_KEPT = 10        # per scanner and kind
DURATIONS_USED = 5         # the typical time is the median of the latest this many


def record_duration(scanner: str, kind: str, seconds: float) -> None:
    now = time.time()
    _run("INSERT INTO durations (scanner, kind, seconds, at) VALUES (?, ?, ?, ?)",
         (scanner, kind, float(seconds), now))
    _run("DELETE FROM durations WHERE scanner = ? AND kind = ? AND rowid NOT IN (SELECT rowid FROM durations "
         "WHERE scanner = ? AND kind = ? ORDER BY at DESC, rowid DESC LIMIT ?)", (scanner, kind, scanner, kind, DURATIONS_KEPT))


def typical_duration(scanner: str, kind: str) -> Optional[float]:
    """The median of the latest successful scans of this scanner and kind, or None."""
    rows = _run("SELECT seconds FROM durations WHERE scanner = ? AND kind = ? ORDER BY at DESC, rowid DESC LIMIT ?",
                (scanner, kind, DURATIONS_USED), fetch=True)
    values = sorted(r[0] for r in rows)
    if not values:
        return None
    middle = len(values) // 2
    return values[middle] if len(values) % 2 else (values[middle - 1] + values[middle]) / 2


# ---- meta and seen ------------------------------------------------------------------

def get_meta(key: str) -> Optional[str]:
    rows = _run("SELECT value FROM meta WHERE key = ?", (key,), fetch=True)
    return rows[0][0] if rows else None


def set_meta(key: str, value: str) -> None:
    _run("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value))


def first_time(delivery_id: str) -> bool:
    """Record an async delivery id. False if it was already handled (deliveries repeat)."""
    now = time.time()
    with _lock:
        conn = _connect()
        try:
            conn.execute("DELETE FROM seen WHERE at < ?", (now - SEEN_KEEP_SECONDS,))
            try:
                conn.execute("INSERT INTO seen (delivery_id, at) VALUES (?, ?)", (delivery_id, now))
                conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False
        finally:
            conn.close()
