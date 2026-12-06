# SPDX-License-Identifier: Apache-2.0
"""The app-scanner framework: scanners for App Aftercare's My Apps (contract 1.4, PERS-02).

Core calls POST /hook with signed envelopes:

- scanner.catalogue      -> {scanners: [...]}: every scanner plugin loaded here
- scan.requested         -> {accepted: true} | {accepted: false, code, message}
- scanner.folders        -> {folders: [{name, path}], parent, truncated, message}: the
                            allowed folders, for 📁 Browse… in the App survey (contract 2.1)
- app.scanner.configured / app.scanner.removed / app.deleted (async): timers

Every call is verified (signature, timestamp, contract major) before anything else.
A scan request is checked quickly here (scanner known, folder allowed, address allowed,
room in the queue) and answered within core's 3 seconds; the scan itself runs later in
its own container (worker.py) and is reported through core's plugin service API.

It imports nothing from core and reads none of core's files or databases. It talks to
core only through the published contract (contract/, Apache-2.0).
"""

import json
import threading
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response

import core_client
import scheduler
import settings
import store
import targets
import worker as worker_module
from launcher.docker import DockerLauncher
from scanner_api import load_all
from verify import verify_delivery

DOCKER_CHECK_SECONDS = 15
NO_DOCKER = "The scanner can't reach Docker. Check that app-scanner-docker is running."
# In plain words (PERS-06): it says the check didn't finish, so it can't be read as "nothing found".
RESTART_MESSAGE = ("Cut short: the scanning service restarted while this check was running, "
                   "so it didn't finish. Run it again.")

state = {"scanners": {}, "worker": None, "launcher": None, "docker": (0.0, False)}


def setup(launcher=None, scanners=None) -> None:
    """Load scanners and build the worker. Tests call it with fakes; startup with the real ones."""
    state["launcher"] = launcher or DockerLauncher()
    state["scanners"] = scanners if scanners is not None else load_all(settings.scanners_dir(),
                                                                         settings.enabled_scanners())
    state["worker"] = worker_module.Worker(state["launcher"], state["scanners"])
    state["docker"] = (0.0, False)


def report_interrupted() -> int:
    """Runs queued or running when the framework stopped: tell core they failed."""
    count = 0
    for run_id in store.take_interrupted():
        try:
            core_client.report_status(run_id, "failed", RESTART_MESSAGE)
            count += 1
        except core_client.CoreError:
            pass
    return count


def _start_background() -> None:
    """Leftovers, interrupted runs, workers, the clock, and report clean-up."""
    removed = state["launcher"].remove_leftovers()
    if removed:
        print(f"[app-scanner] removed {removed} leftover scan container(s)")
    report_interrupted()
    state["worker"].start()
    scheduler.start(state["worker"])

    def clean():
        while True:
            worker_module.clean_old_reports()
            time.sleep(6 * 3600)
    threading.Thread(target=clean, daemon=True).start()


@asynccontextmanager
async def lifespan(_app):
    setup()
    print(f"[app-scanner] scanners: {', '.join(state['scanners']) or 'none'}")
    _start_background()
    yield


app = FastAPI(title="App Aftercare app-scanner framework", lifespan=lifespan)


def _docker_ok() -> bool:
    checked_at, ok = state["docker"]
    if time.monotonic() - checked_at > DOCKER_CHECK_SECONDS:
        ok = bool(state["launcher"] and state["launcher"].available())
        state["docker"] = (time.monotonic(), ok)
    return ok


def catalogue() -> dict:
    docker_ok = _docker_ok()
    entries = []
    for scanner in state["scanners"].values():
        entry = scanner.catalogue_entry()
        entry["ready"] = docker_ok
        if not docker_ok:
            entry["message"] = NO_DOCKER
        elif "code" in scanner.needs and not settings.roots():
            entry["message"] = "Local folders need APP_SCANNER_ROOT_1 in .env; public git URLs work without it."
        entries.append(entry)
    return {"scanners": entries}


def scan(data: dict) -> dict:
    scanner = state["scanners"].get(str(data.get("scanner", "")))
    if scanner is None:
        return {"accepted": False, "code": "invalid", "message": "That scanner isn't installed here."}
    if not _docker_ok():
        return {"accepted": False, "code": "not_ready", "message": NO_DOCKER}
    job = worker_module.Job(run_id=str(data.get("run_id", "")), scanner=scanner.id,
                            target=data.get("target") or {}, options=data.get("options") or {},
                            trigger=str(data.get("trigger", "manual")))
    if not job.run_id:
        return {"accepted": False, "code": "invalid"}
    try:
        worker_module.check_target(job, scanner)
    except targets.TargetError as e:
        return {"accepted": False, "code": e.code, "message": str(e)}
    try:
        state["worker"].submit(job)
    except worker_module.Busy:
        return {"accepted": False, "code": "busy",
                "message": "The scanner queue is full. Try again in a few minutes."}
    return {"accepted": True}


def on_event(event: str, data: dict) -> None:
    user_id, app_id = str(data.get("user_id", "")), str(data.get("app_id", ""))
    if not (user_id and app_id):
        return
    if event == "app.scanner.configured":
        if str(data.get("scanner", "")) not in state["scanners"]:
            return  # not loaded here; no timer for a scanner that can't run
        scheduler.set_schedule(user_id, app_id, str(data.get("scanner", "")), data.get("schedule") or {})
    elif event == "app.scanner.removed":
        store.delete_timer(user_id, app_id, str(data.get("scanner", "")))
    elif event == "app.deleted":
        store.delete_timer(user_id, app_id)


@app.post("/hook")
async def hook(request: Request):
    body = await request.body()  # raw bytes: the signature covers exactly these
    if not verify_delivery(settings.signing_secret(), request.headers, body):
        print("[app-scanner] refused a call: bad signature, stale timestamp or unsupported contract")
        return Response(status_code=401)
    envelope = json.loads(body)
    event, data = envelope.get("event"), envelope.get("data") or {}
    # Never log `data`: a scan request carries a folder path and the app's addresses.
    if event == "scanner.catalogue":
        return catalogue()
    if event == "scan.requested":
        return scan(data)
    if event == "scanner.folders":
        # 📁 Browse… in the App survey (contract 2.1): only folders inside the allowed roots.
        path = data.get("path")
        return targets.list_folders(path.strip() if isinstance(path, str) and path.strip() else None)
    if event in ("app.scanner.configured", "app.scanner.removed", "app.deleted"):
        if store.first_time(str(envelope.get("delivery_id", ""))):
            on_event(event, data)
    return {"ok": True}


@app.get("/healthz")
async def healthz():
    return {"ok": True}
