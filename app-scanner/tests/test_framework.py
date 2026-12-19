# SPDX-License-Identifier: Apache-2.0
"""The app-scanner framework against the vendored contract fixtures. No core, no Docker."""

import dataclasses
import json
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from conftest import FIXTURES, ROOT, signed

TARGET = {"code": {"kind": "local_path", "value": "/home/you/code/my-app"},
          "urls": {"local": "http://localhost:3000", "public": None}, "app_kind": "spa",
          "api_spec_url": None, "owner_confirmed": False}


def hook(env, event, data, **kwargs):
    body, headers = signed(env, event, data, **kwargs)
    return TestClient(env.app.app).post("/hook", content=body, headers=headers)


def scan_data(scanner="trivy", run_id="run-1", target=None, options=None):
    return {"run_id": run_id, "user_id": "u1", "app_id": "a1", "scanner": scanner, "trigger": "manual",
            "target": target or TARGET, "options": options or {}}


# ---- the contract ---------------------------------------------------------------

def test_verify_is_the_contracts_own():
    assert (ROOT / "src" / "verify.py").read_text() == (ROOT / "contract" / "verify.py").read_text()


@pytest.mark.parametrize("name", sorted(p.name for p in (FIXTURES / "deliveries").glob("*.json")))
def test_fixtures_are_accepted_or_refused_as_documented(env, name):
    fixture = json.loads((FIXTURES / "deliveries" / name).read_text())
    response = TestClient(env.app.app).post("/hook", content=fixture["body"].encode(), headers=fixture["headers"])
    ok = fixture["expect"]["signature_valid"] and fixture["expect"]["contract_compatible"]
    assert response.status_code == (200 if ok else 401)


# ---- catalogue -------------------------------------------------------------------

def test_catalogue_lists_the_loaded_scanners(env):
    answer = hook(env, "scanner.catalogue", {"user_id": "u1"}).json()
    ids = [s["id"] for s in answer["scanners"]]
    assert ids == ["trivy", "nuclei", "zap", "opengrep"]
    assert all(s["ready"] for s in answer["scanners"])
    trivy = answer["scanners"][0]
    assert trivy["needs"] == ["code"] and trivy["questions"] and trivy["defaults"]["run_now"] is True


def test_catalogue_says_when_docker_is_unreachable(env):
    env.launcher.ok = False
    env.app.state["docker"] = (0.0, False)
    answer = hook(env, "scanner.catalogue", {"user_id": "u1"}).json()
    assert not any(s["ready"] for s in answer["scanners"])
    assert "app-scanner-docker" in answer["scanners"][0]["message"]


# ---- scan.requested ----------------------------------------------------------------

def test_scan_is_accepted_and_queued_without_writing_the_target(env):
    assert hook(env, "scan.requested", scan_data()).json() == {"accepted": True}
    db = sqlite3.connect(env.tmp / "data" / "store.sqlite")
    dump = "\n".join(db.iterdump())
    assert "run-1" in dump and "/home/you/code" not in dump and "localhost" not in dump


@pytest.mark.parametrize("value, fragment", [
    ("/home/someone-else/app", "isn't inside a folder shared with the scanner"),
    ("/home/you/code/missing", "doesn't exist"),
    ("/home/you/code/../etc", "isn't allowed"),
])
def test_folders_outside_the_roots_are_refused(env, value, fragment):
    target = {**TARGET, "code": {"kind": "local_path", "value": value}}
    answer = hook(env, "scan.requested", scan_data(target=target)).json()
    assert answer["accepted"] is False and answer["code"] == "target_not_allowed"
    assert fragment in answer["message"]


def test_symlinks_out_of_a_root_are_refused(env, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (env.root / "sneaky").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not available here")
    target = {**TARGET, "code": {"kind": "local_path", "value": "/home/you/code/sneaky"}}
    answer = hook(env, "scan.requested", scan_data(target=target)).json()
    assert answer["accepted"] is False and "links outside" in answer["message"]


def test_windows_roots_match_case_and_separators(env, monkeypatch):
    monkeypatch.setenv("APP_SCANNER_ROOT_1", "C:\\Users\\Me\\Code")
    import targets
    folder = targets.resolve_code_folder("c:/users/me/code\\my-app")
    assert folder.relative == "my-app" and folder.slot == 1


# ---- scanner.folders (📁 Browse…, contract 2.1) -----------------------------------------

def test_folders_without_a_path_lists_the_roots(env):
    assert hook(env, "scanner.folders", {"user_id": "u1"}).json() == {
        "folders": [{"name": "/home/you/code", "path": "/home/you/code"}]}


def test_folders_lists_only_folders_inside_sorted(env):
    for name in ("Zeta", "alpha", ".git", "node_modules"):
        (env.root / name).mkdir()
    (env.root / "notes.txt").write_text("not a folder")
    answer = hook(env, "scanner.folders", {"user_id": "u1", "path": "/home/you/code"}).json()
    assert [f["name"] for f in answer["folders"]] == ["alpha", "my-app", "Zeta"]
    assert answer["folders"][1]["path"] == "/home/you/code/my-app"
    assert answer["parent"] is None and answer["truncated"] is False


def test_folders_one_level_down_has_a_parent(env):
    (env.root / "my-app" / "web").mkdir()
    answer = hook(env, "scanner.folders", {"user_id": "u1", "path": "/home/you/code/my-app/"}).json()
    assert answer["folders"] == [{"name": "web", "path": "/home/you/code/my-app/web"}]
    assert answer["parent"] == "/home/you/code"


@pytest.mark.parametrize("value, fragment", [
    ("/home/someone-else", "isn't inside a folder shared with the scanner"),
    ("/home/you/code/../etc", "isn't allowed"),
    ("/home/you/code/missing", "doesn't exist"),
])
def test_folders_outside_the_roots_are_refused(env, value, fragment):
    answer = hook(env, "scanner.folders", {"user_id": "u1", "path": value}).json()
    assert answer["folders"] == [] and fragment in answer["message"]


def test_folders_leave_out_links_out_of_a_root(env, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (env.root / "sneaky").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not available here")
    answer = hook(env, "scanner.folders", {"user_id": "u1", "path": "/home/you/code"}).json()
    assert [f["name"] for f in answer["folders"]] == ["my-app"]


def test_folders_are_written_the_way_a_windows_root_is(env, monkeypatch):
    monkeypatch.setenv("APP_SCANNER_ROOT_1", "C:\\Users\\Me\\Code\\")
    roots = hook(env, "scanner.folders", {"user_id": "u1"}).json()
    assert roots["folders"] == [{"name": "C:\\Users\\Me\\Code\\", "path": "C:\\Users\\Me\\Code"}]
    inside = hook(env, "scanner.folders", {"user_id": "u1", "path": "c:/users/me/code"}).json()
    assert inside["folders"] == [{"name": "my-app", "path": "C:\\Users\\Me\\Code\\my-app"}]


def test_folders_with_no_roots_say_how_to_add_one(env, monkeypatch):
    monkeypatch.delenv("APP_SCANNER_ROOT_1")
    answer = hook(env, "scanner.folders", {"user_id": "u1"}).json()
    assert answer["folders"] == [] and "APP_SCANNER_ROOT_1" in answer["message"]


def test_queue_full_is_busy(env, monkeypatch):
    monkeypatch.setenv("APP_SCANNER_QUEUE_LIMIT", "1")
    env.app.setup(launcher=env.launcher)
    assert hook(env, "scan.requested", scan_data(run_id="r1")).json()["accepted"] is True
    answer = hook(env, "scan.requested", scan_data(run_id="r2")).json()
    assert answer == {"accepted": False, "code": "busy",
                      "message": "The scanner queue is full. Try again in a few minutes."}


# ---- addresses ---------------------------------------------------------------------

def test_local_addresses_are_rewritten_and_aftercares_ports_refused(env):
    import targets
    assert targets.check_url("http://localhost:3000/app", local=True) == "http://host.docker.internal:3000/app"
    with pytest.raises(targets.TargetError, match="belongs to App Aftercare"):
        targets.check_url("http://localhost:8501", local=True)
    with pytest.raises(targets.TargetError, match="on this computer"):
        targets.check_url("http://192.168.1.5:3000", local=True)


def test_public_addresses_must_be_public_and_https(env):
    import targets
    assert targets.check_url("https://app.example.com", local=False, resolver=lambda h: ["93.184.216.34"])
    with pytest.raises(targets.TargetError, match="private network"):
        targets.check_url("https://app.example.com", local=False, resolver=lambda h: ["10.0.0.5"])
    with pytest.raises(targets.TargetError, match="must be https"):
        targets.check_url("http://app.example.com", local=False, resolver=lambda h: ["93.184.216.34"])


# ---- running a job -------------------------------------------------------------------

def run_job(env, scanner="trivy", target=None, options=None, trigger="manual", run_id="run-1"):
    import worker
    job = worker.Job(run_id=run_id, scanner=scanner, target=target or TARGET, options=options or {},
                     trigger=trigger)
    env.app.state["worker"].run(job)
    return env.core.last(run_id)


def test_a_trivy_run_mounts_the_resolved_folder_and_reports(env):
    report = {"Results": [{"Target": "package-lock.json", "Class": "lang-pkgs", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "lodash", "InstalledVersion": "4.17.0", "FixedVersion": "4.17.21",
         "Severity": "HIGH", "Title": "Prototype pollution", "PrimaryURL": "https://avd.example/CVE-1"}]}]}
    env.launcher.writes["trivy"] = {"report.json": json.dumps(report)}
    kind, run_id, body = run_job(env)
    assert kind == "result"
    box = env.launcher.runs[-1]["box"]
    assert box.code_inside == str((env.root / "my-app").resolve())
    assert box.image.startswith("aquasec/trivy:")
    assert body["summary"]["high"] == 1
    assert body["findings"][0]["fix"] == "Upgrade lodash to 4.17.21 or later."
    assert ("status", "run-1", "running", "") in env.core.reports


def test_the_folder_comes_from_each_request(env):
    (env.root / "app-b").mkdir()
    env.launcher.writes["trivy"] = {"report.json": json.dumps({"Results": []})}
    run_job(env, run_id="r-a")
    run_job(env, run_id="r-b", target={**TARGET, "code": {"kind": "local_path", "value": "/home/you/code/app-b"}})
    mounted = [r["box"].code_inside for r in env.launcher.runs if r["box"].scanner_id == "trivy"]
    assert mounted[0].endswith("my-app") and mounted[1].endswith("app-b")


def test_a_local_app_that_isnt_running_is_skipped(env, monkeypatch):
    import worker
    monkeypatch.setattr(worker, "_is_up", lambda url: False)
    kind, _, status, message = run_job(env, scanner="zap")
    assert (kind, status) == ("status", "skipped")
    assert "wasn't running at http://localhost:3000" in message


def test_active_options_are_switched_off_for_an_unconfirmed_public_address(env, monkeypatch):
    import targets
    monkeypatch.setattr(targets, "_resolve", lambda host: ["93.184.216.34"])
    target = {**TARGET, "urls": {"local": None, "public": "https://app.example.com"}, "owner_confirmed": False}
    run_job(env, scanner="nuclei", target=target, options={"intrusive": "Yes"})
    args = env.launcher.runs[-1]["spec"].args
    assert "intrusive" in args[args.index("-exclude-tags") + 1]
    assert "-no-interactsh" in args
    kind, _, body = env.core.last("run-1")
    assert "passive checks only" in body["message"]


def test_active_options_run_for_a_local_address(env):
    run_job(env, scanner="nuclei", options={"intrusive": "Yes"})
    args = [r for r in env.launcher.runs if r["box"].scanner_id == "nuclei"][-1]["spec"].args
    assert args[args.index("-exclude-tags") + 1] == "dos,fuzz"


def test_a_timeout_fails_the_run(env):
    env.launcher.timed_out = True
    kind, _, status, message = run_job(env)
    assert status == "failed" and "Took too long" in message


def test_a_missing_folder_at_schedule_time_is_a_skip(env):
    target = {**TARGET, "code": {"kind": "local_path", "value": "/home/you/code/gone"}}
    _, _, status, _ = run_job(env, target=target, trigger="schedule")
    assert status == "skipped"


def test_git_urls_are_cloned_then_removed(env, monkeypatch):
    import targets
    monkeypatch.setattr(targets, "_resolve", lambda host: ["140.82.112.3"])
    env.launcher.writes["trivy"] = {"report.json": json.dumps({"Results": []})}
    target = {**TARGET, "code": {"kind": "git_url", "value": "https://github.com/you/app"}}
    run_job(env, target=target)
    git = env.launcher.runs[0]
    assert git["box"].scanner_id == "git" and git["box"].user == "1000:1000"
    assert "https://github.com/you/app" in git["spec"].args
    assert not (env.tmp / "data" / "work" / "run-1" / "src").exists()


def test_runspec_cannot_carry_an_image_mounts_or_privileges():
    from scanner_api import RunSpec
    fields = {f.name for f in dataclasses.fields(RunSpec)}
    assert fields == {"args", "env", "timeout_seconds", "accept_exit_codes", "entrypoint"}


def test_old_reports_are_cleaned(env):
    import worker
    old = env.tmp / "data" / "work" / "old-run"
    old.mkdir(parents=True)
    # Measured from the folder's own time: the test clock is fixed, file times are real.
    assert worker.clean_old_reports(now=old.stat().st_mtime + 6 * 86400) == 0
    assert worker.clean_old_reports(now=old.stat().st_mtime + 8 * 86400) == 1


# ---- schedules -------------------------------------------------------------------------

def test_next_due_daily_and_weekly(env):
    import scheduler
    from datetime import datetime, timezone
    monday_8 = datetime(2026, 11, 23, 8, 0, tzinfo=timezone.utc).timestamp()
    assert scheduler.next_due({"kind": "daily", "time": "09:00"}, monday_8) == monday_8 + 3600
    weds = scheduler.next_due({"kind": "weekly", "day": "wed", "time": "09:00"}, monday_8)
    assert weds == monday_8 + 2 * 86400 + 3600
    assert scheduler.next_due({"kind": "off"}, monday_8) is None


def test_events_set_and_drop_timers(env):
    import store
    schedule = {"kind": "weekly", "day": "mon", "time": "09:00"}
    hook(env, "app.scanner.configured", {"user_id": "u1", "app_id": "a1", "scanner": "trivy",
                                         "schedule": schedule}, delivery_id="d1")
    assert store.get_timer("u1", "a1", "trivy")["schedule"] == schedule
    hook(env, "app.deleted", {"user_id": "u1", "app_id": "a1"}, delivery_id="d2")
    assert store.get_timer("u1", "a1", "trivy") is None


def test_due_timers_ask_core_and_drop_when_not_scheduled(env):
    import scheduler
    import store
    store.put_timer("u1", "a1", "trivy", {"kind": "daily", "time": "09:00"}, time.time() - 5)
    store.put_timer("u1", "a2", "trivy", {"kind": "daily", "time": "09:00"}, time.time() - 5)
    env.core.scheduled[("u1", "a1", "trivy")] = {"run_id": "sched-1", "target": TARGET, "options": {}}
    started = scheduler.fire_due(env.app.state["worker"])
    assert started == 1
    assert store.get_timer("u1", "a2", "trivy") is None          # core said not_scheduled
    assert store.get_timer("u1", "a1", "trivy")["next_due"] > time.time()


def test_timers_for_scanners_not_loaded_are_dropped_without_a_run(env):
    import scheduler
    import store
    store.put_timer("u1", "a1", "gone", {"kind": "daily", "time": "09:00"}, time.time() - 5)
    env.core.scheduled[("u1", "a1", "gone")] = {"run_id": "sched-x", "target": TARGET, "options": {}}
    assert scheduler.fire_due(env.app.state["worker"]) == 0
    assert store.get_timer("u1", "a1", "gone") is None
    assert env.launcher.runs == [] and not [r for r in env.core.reports if r[1] == "sched-x"]


def test_no_timer_is_set_for_a_scanner_not_loaded(env):
    import store
    hook(env, "app.scanner.configured", {"user_id": "u1", "app_id": "a1", "scanner": "gone",
                                         "schedule": {"kind": "daily", "time": "09:00"}}, delivery_id="d9")
    assert store.get_timer("u1", "a1", "gone") is None


def test_missed_schedules_run_once_soon_after_a_restart(env):
    import scheduler
    import store
    store.put_timer("u1", "a1", "trivy", {"kind": "daily", "time": "09:00"}, time.time() - 3 * 86400)
    assert scheduler.catch_up() == 1
    due = store.get_timer("u1", "a1", "trivy")["next_due"]
    assert time.time() < due <= time.time() + scheduler.CATCH_UP_DELAY_SECONDS + 1


def test_resync_matches_cores_schedules(env):
    import scheduler
    import store
    store.put_timer("u1", "stale", "trivy", {"kind": "daily", "time": "09:00"}, time.time() + 60)
    env.core.schedules = [{"user_id": "u1", "app_id": "a1", "scanner": "zap",
                           "schedule": {"kind": "daily", "time": "10:00"}}]
    assert scheduler.resync() == 1
    assert [(t["app_id"], t["scanner"]) for t in store.all_timers()] == [("a1", "zap")]
    # A scanner this install doesn't load gets no timer.
    env.core.schedules.append({"user_id": "u1", "app_id": "a2", "scanner": "gone",
                               "schedule": {"kind": "daily", "time": "10:00"}})
    assert scheduler.resync(loaded={"trivy", "nuclei", "zap", "opengrep"}) == 1
    assert [(t["app_id"], t["scanner"]) for t in store.all_timers()] == [("a1", "zap")]


def test_interrupted_runs_are_reported_after_a_restart(env):
    import store
    store.add_in_flight("left-over", "trivy")
    assert env.app.report_interrupted() == 1
    assert env.core.last("left-over")[2:] == ("failed", env.app.RESTART_MESSAGE)
    assert "didn't finish" in env.app.RESTART_MESSAGE
    assert store.take_interrupted() == []
