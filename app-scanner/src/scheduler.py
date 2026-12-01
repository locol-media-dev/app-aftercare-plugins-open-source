# SPDX-License-Identifier: Apache-2.0
"""The clock for scheduled scans (PERS-02). Core stores schedules; this keeps time.

Timers come from three places: app.scanner.configured / removed and app.deleted
events, and a full resync from core's schedules route at startup and every hour, so a
lost event or a wiped store heals itself.

When a timer is due, core is asked for a run (core_client.scheduled_run). Core answers
with the app's *current* target, or not_scheduled, which drops the timer. A timer for a
scanner this install doesn't load (taken out of APP_SCANNER_PLUGINS) is dropped without
asking core, so a removed scanner's schedule doesn't start runs that can only fail. Due timers
run one after another through the worker's queue. After downtime a missed schedule
runs once, soon after startup, not once per missed slot.

Times are in TZ (the install's time zone), the same one core shows next to the
schedule. Daylight-saving changes keep the wall-clock time.
"""

import threading
import time
from datetime import datetime, timedelta
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import core_client
import settings
import store

TICK_SECONDS = 30
RESYNC_SECONDS = 3600
CATCH_UP_DELAY_SECONDS = 60
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _zone():
    try:
        return ZoneInfo(settings.timezone_name())
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo("UTC")


def next_due(schedule: dict, after: float) -> Optional[float]:
    """The first moment strictly after `after` that `schedule` fires, or None when off."""
    kind = (schedule or {}).get("kind")
    if kind not in ("daily", "weekly"):
        return None
    try:
        hour, minute = (int(p) for p in str(schedule.get("time", "")).split(":"))
    except ValueError:
        return None
    now = datetime.fromtimestamp(after, _zone())
    candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if kind == "daily":
        if candidate <= now:
            candidate += timedelta(days=1)
    else:
        if schedule.get("day") not in DAYS:
            return None
        ahead = (DAYS.index(schedule["day"]) - now.weekday()) % 7
        candidate += timedelta(days=ahead)
        if candidate <= now:
            candidate += timedelta(days=7)
    return candidate.timestamp()


def set_schedule(user_id: str, app_id: str, scanner: str, schedule: dict, now: Optional[float] = None) -> None:
    """Add or change a timer. An unchanged schedule keeps its next due time."""
    now = time.time() if now is None else now
    due = next_due(schedule, now)
    if due is None:
        store.delete_timer(user_id, app_id, scanner)
        return
    existing = store.get_timer(user_id, app_id, scanner)
    if existing and existing["schedule"] == schedule:
        return
    store.put_timer(user_id, app_id, scanner, schedule, due)


def resync(now: Optional[float] = None, loaded=None) -> int:
    """Make the timers match core's schedules. Returns how many there are.

    `loaded`: the scanner ids this install runs. Schedules for any other scanner get no
    timer (core keeps them, and they come back if the scanner is added again)."""
    now = time.time() if now is None else now
    schedules = core_client.all_schedules()
    wanted = set()
    for entry in schedules:
        if loaded is not None and entry["scanner"] not in loaded:
            continue
        key = (entry["user_id"], entry["app_id"], entry["scanner"])
        wanted.add(key)
        set_schedule(*key, entry.get("schedule") or {}, now=now)
    for timer in store.all_timers():
        if (timer["user_id"], timer["app_id"], timer["scanner"]) not in wanted:
            store.delete_timer(timer["user_id"], timer["app_id"], timer["scanner"])
    return len(wanted)


def catch_up(now: Optional[float] = None) -> int:
    """After a restart: every overdue timer fires once, soon."""
    now = time.time() if now is None else now
    overdue = [t for t in store.all_timers() if t["next_due"] < now]
    for timer in overdue:
        store.put_timer(timer["user_id"], timer["app_id"], timer["scanner"], timer["schedule"],
                        now + CATCH_UP_DELAY_SECONDS)
    return len(overdue)


def fire_due(worker, now: Optional[float] = None) -> int:
    """Start a run for each due timer while the queue has room. Returns how many started."""
    from worker import Busy, Job
    now = time.time() if now is None else now
    started = 0
    for timer in store.due_timers(now):
        if not worker.has_room():
            break  # still due; the next tick tries again
        user_id, app_id, scanner = timer["user_id"], timer["app_id"], timer["scanner"]
        if scanner not in worker.scanners:
            store.delete_timer(user_id, app_id, scanner)
            continue  # not loaded here: a run could only fail
        try:
            run = core_client.scheduled_run(user_id, app_id, scanner)
        except core_client.CoreError as e:
            print(f"[app-scanner] couldn't start a scheduled {scanner} run ({e.status}); trying next tick")
            continue
        if run is None:
            store.delete_timer(user_id, app_id, scanner)
            continue
        due = next_due(timer["schedule"], now)
        if due is not None:
            store.put_timer(user_id, app_id, scanner, timer["schedule"], due)
        try:
            worker.submit(Job(run_id=run["run_id"], scanner=scanner, target=run.get("target") or {},
                              options=run.get("options") or {}, trigger="schedule"))
            started += 1
        except Busy:
            core_client.report_status(run["run_id"], "skipped", "The scanner queue was full at the scheduled time.")
    return started


def start(worker) -> None:
    def loop():
        last_sync = 0.0
        while True:
            now = time.time()
            if now - last_sync >= RESYNC_SECONDS:
                try:
                    count = resync(now, loaded=set(worker.scanners))
                    print(f"[app-scanner] {count} schedule(s) from core")
                    last_sync = now
                except core_client.CoreError as e:
                    print(f"[app-scanner] couldn't read schedules from core ({e.status}); retrying")
                    last_sync = now - RESYNC_SECONDS + 60
            try:
                fire_due(worker, now)
            except Exception as e:  # the clock must keep running
                print(f"[app-scanner] scheduler tick failed ({type(e).__name__})")
            time.sleep(TICK_SECONDS)

    catch_up()
    threading.Thread(target=loop, daemon=True).start()
