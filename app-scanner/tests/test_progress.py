# SPDX-License-Identifier: Apache-2.0
"""PERS-06: steps, the scanner's output, masking, plain failures, and checked preparation.
No Docker, no core: the fakes in conftest.py stand in for both."""

import json
import time

from test_framework import TARGET, run_job


def _trivy_report(env):
    env.launcher.writes["trivy"] = {"report.json": json.dumps({"Results": []})}


def test_a_code_scan_reports_its_steps_in_order(env):
    _trivy_report(env)
    run_job(env)
    assert env.core.steps("run-1") == ["Scanning", "Reading the results"]


def test_a_url_scan_checks_the_app_and_downloads_checks_first(env):
    env.launcher.outputs = ["[INF] Templates downloaded", "[0:00:10] | Requests: 20/100 (20%)"]
    run_job(env, scanner="nuclei")
    steps = env.core.steps("run-1")
    assert steps[0] == "Checking your app is running at http://localhost:3000"
    assert steps[1] == "Downloading Nuclei's checks (first time, or once a day)"
    assert steps[2:] == ["Scanning", "Reading the results"]


def test_a_first_image_download_is_a_step(env):
    _trivy_report(env)
    env.launcher.pull = True
    run_job(env)
    assert env.core.steps("run-1")[0] == "Downloading Trivy (first time only)"


def test_output_is_sent_with_the_result_under_dividers(env):
    _trivy_report(env)
    env.launcher.outputs = ["INFO Number of language-specific files num=1"]
    run_job(env)
    sent = env.core.outputs["run-1"]
    assert "── Scanning ──" in sent and "Number of language-specific files" in sent


def test_secrets_never_leave_in_output(env):
    _trivy_report(env)
    env.launcher.outputs = ["found AKIAIOSFODNN7EXAMPLE\nAuthorization: Bearer abcdefghijklmnop\npassword=hunter22"]
    run_job(env)
    sent = env.core.outputs["run-1"]
    for secret in ("AKIAIOSFODNN7EXAMPLE", "abcdefghijklmnop", "hunter22"):
        assert secret not in sent
    assert "‹hidden›" in sent


def test_nuclei_results_are_dropped_from_the_output(env):
    scan = ("[INF] Running scan\n"
            "[exposed-token] [http] [high] http://host.docker.internal:3000/.env [\"sk_live_abc\"]\n"
            "[0:00:20] | Templates: 10 | Requests: 50/100 (50%)")
    env.launcher.outputs = ["", scan]
    run_job(env, scanner="nuclei")
    sent = env.core.outputs["run-1"]
    assert "exposed-token" not in sent and "sk_live_abc" not in sent
    assert "[INF] Running scan" in sent and "(50%)" in sent


def test_nuclei_progress_comes_from_its_stats_line(env):
    worker_scanner = env.app.state["worker"].scanners["nuclei"]
    assert worker_scanner.progress("[0:00:20] | Templates: 10 | Requests: 50/100 (50%)") == 50
    assert worker_scanner.progress("[INF] something (12%)") is None


def test_nuclei_with_no_checks_fails_in_plain_words(env):
    env.launcher.outputs = ["", "[FTL] Could not run nuclei: no templates provided for scan"]
    env.launcher.exit_codes = [0, 1]          # the update "succeeds", the scan doesn't
    kind, _run, status, message = run_job(env, scanner="nuclei")
    assert status == "failed" and message.startswith("Nuclei had no checks to run")
    assert "exit code" not in message


def test_an_unknown_failure_points_to_the_output(env):
    env.launcher.exit_codes = [2]
    _kind, _run, status, message = run_job(env)
    assert status == "failed"
    assert message == "Trivy stopped with an error. What it printed is under Technical details."
    assert "run-1" in env.core.outputs                     # the output goes with the failure


def test_running_out_of_memory_says_so(env):
    env.launcher.exit_codes = [137]
    _kind, _run, _status, message = run_job(env)
    assert "ran out of memory" in message


def test_a_crash_at_the_thread_limit_says_so(env):
    # Nuclei 3.3.8 at pids 512: the reason comes first, then a long goroutine dump.
    dump = "\n".join(f"goroutine {i} [select]:\n\truntime.gopark(...)" for i in range(200))
    env.launcher.outputs = ["", "runtime/cgo: pthread_create failed: Resource temporarily unavailable\n"
                                "SIGABRT: abort\n" + dump]
    env.launcher.exit_codes = [0, 2]
    _kind, _run, status, message = run_job(env, scanner="nuclei")
    assert status == "failed"
    assert message.startswith("Nuclei needed more threads than its limit (2048)")


def test_scanners_get_their_thread_limit_within_bounds():
    from worker import _pids
    assert _pids({}) == 512
    assert _pids({"pids": 2048}) == 2048
    assert _pids({"pids": 100000}) == 4096 and _pids({"pids": 1}) == 64
    assert _pids({"pids": "lots"}) == 512


def test_the_box_carries_the_scanners_thread_limit(env):
    env.launcher.outputs = ["", "[INF] Running scan"]
    run_job(env, scanner="nuclei")
    scans = [r for r in env.launcher.runs if r["spec"].entrypoint is None]
    assert scans and all(r["box"].pids == 2048 for r in scans)


def test_a_timeout_says_how_long_it_took(env):
    env.launcher.timed_out = True
    _kind, _run, _status, message = run_job(env)
    assert message.startswith("Took too long (12 s)")


def test_a_successful_prepare_that_left_no_files_is_not_recorded(env):
    # PERS-06 bug 1 and 2: Nuclei's update exited 0 and downloaded nothing, and the
    # framework then skipped updating for a day.
    import store
    env.launcher.expect_count = 0
    run_job(env, scanner="nuclei")
    assert store.get_meta("nuclei:prepared_at") is None
    env.launcher.expect_count = 1000
    run_job(env, scanner="nuclei", run_id="run-2")
    assert store.get_meta("nuclei:prepared_at") is not None


def test_a_recent_prepare_mark_over_an_empty_cache_prepares_again(env):
    # PERS-06 bug 3: a mark recorded by the older, exit-code-trusting version kept every
    # Nuclei scan failing ("could not find template /cache/templates") for a day.
    import time

    import store
    store.set_meta("nuclei:prepared_at", str(time.time()))
    env.launcher.expect_count = 0
    run_job(env, scanner="nuclei")
    assert not store.get_meta("nuclei:prepared_at")
    assert any("-update-templates" in (run["spec"].args or []) for run in env.launcher.runs)


def test_the_update_step_no_longer_disables_the_update(env):
    nuclei = env.app.state["worker"].scanners["nuclei"]
    from scanner_api import Context
    steps = nuclei.prepare(Context(run_id="r", options={}, url="http://x", cache_path="/cache"))
    assert "-disable-update-check" not in steps[0].args
    scan = nuclei.build_run(Context(run_id="r", options={}, url="http://x", cache_path="/cache"))
    assert "-silent" not in scan.args and "-stats" in scan.args and "-disable-update-check" in scan.args


def test_the_log_has_a_line_per_stage_and_no_paths(env, capsys):
    _trivy_report(env)
    run_job(env)
    log = capsys.readouterr().out
    assert "run run-1 trivy: started" in log and "run run-1 trivy: scanning" in log
    assert "run run-1 trivy: finished (0 found)" in log
    assert "/home/you/code" not in log and str(env.root) not in log


def test_progress_is_throttled(env, monkeypatch):
    import worker
    clock = iter([0.0, 1.0, 2.0, 6.0, 7.0])
    monkeypatch.setattr(worker.time, "monotonic", lambda: next(clock))
    progress = worker.Progress("run-x", env.app.state["worker"].scanners["trivy"])
    progress.step("Scanning", section="Scanning")      # forced: sent at t=0
    progress.output("one")                              # t=1: held back
    progress.output("one\ntwo")                         # t=2: held back
    progress.output("one\ntwo\nthree")                  # t=6: sent
    progress.output("one\ntwo\nthree\nfour")            # t=7: held back
    sent = [p for p in env.core.progress if p["run_id"] == "run-x"]
    assert len(sent) == 2 and sent[-1]["output"].endswith("three")


def test_output_keeps_the_last_64_kb(env):
    import output
    big = "\n".join(f"line {i:06d}" for i in range(20000)) + "\nTHE END"
    kept = output.tail(big)
    assert kept.endswith("THE END") and len(kept.encode()) <= output.LIMIT


def test_the_typical_duration_is_the_median_of_recent_scans(env):
    import store
    assert store.typical_duration("trivy", "k1") is None
    for seconds in (10, 200, 30, 40, 50, 60):      # the oldest (10) is past the latest five
        store.record_duration("trivy", "k1", seconds)
    assert store.typical_duration("trivy", "k1") == 50
    assert store.typical_duration("trivy", "other") is None   # another kind isn't mixed in
    for _ in range(20):
        store.record_duration("trivy", "k1", 5)
    rows = store._run("SELECT COUNT(*) FROM durations WHERE scanner = 'trivy' AND kind = 'k1'", fetch=True)
    assert rows[0][0] == store.DURATIONS_KEPT


def test_a_finished_scan_is_timed_and_the_next_one_says_how_long_it_usually_takes(env):
    _trivy_report(env)
    run_job(env)                                    # the fake launcher takes 12 s
    _trivy_report(env)
    run_job(env, run_id="run-2")
    assert env.core.steps("run-1")[0] == "Scanning"
    assert env.core.steps("run-2")[0] == "Scanning (usually under a minute)"


def test_a_failed_scan_isnt_timed(env):
    import store
    env.launcher.exit_codes = [2]
    run_job(env)
    assert store._run("SELECT COUNT(*) FROM durations", fetch=True)[0][0] == 0


def test_different_settings_are_timed_apart():
    from worker import run_kind
    local = {"url_local": True, "code": None}
    assert run_kind({"detect_stack": "Yes"}, local) != run_kind({"detect_stack": "No"}, local)
    assert run_kind({"a": 1, "b": 2}, local) == run_kind({"b": 2, "a": 1}, local)
    assert len(run_kind({}, local)) == 12


def test_the_estimate_fills_in_and_stops_at_95(env, monkeypatch):
    import worker
    monkeypatch.setattr(worker, "SEND_EVERY", 0.01)
    progress = worker.Progress("run-e", None)
    progress.step("Scanning")
    progress.estimate(0.02)
    time.sleep(0.2)
    progress.stop_estimate()
    sent = [p["progress"] for p in env.core.progress if p["run_id"] == "run-e" and p["progress"] is not None]
    assert sent and max(sent) == 95 and sent == sorted(sent)


def test_a_measured_percentage_beats_the_estimate(env, monkeypatch):
    import worker
    monkeypatch.setattr(worker, "SEND_EVERY", 0.01)
    nuclei = env.app.state["worker"].scanners["nuclei"]
    progress = worker.Progress("run-m", nuclei)
    progress.step("Scanning")
    progress.estimate(0.02)
    progress.output('{"duration":"0:00:10","percent":"17"}')
    time.sleep(0.15)                                # long enough for the estimate to reach 95
    progress.stop_estimate()
    assert progress._progress == 17                 # it stopped once a value was measured


def test_a_containers_output_keeps_its_start_and_its_end():
    from launcher.base import OUTPUT_HEAD, OUTPUT_LIMIT, OUTPUT_TAIL
    from launcher.docker import _OutputBuffer
    buffer = _OutputBuffer()
    buffer.add(b"fatal error: the reason\n")
    for i in range(20000):
        buffer.add(f"goroutine {i:06d} [select]:\n".encode())
    buffer.add(b"THE END\n")
    text = buffer.text()
    assert text.startswith("fatal error: the reason")
    assert text.rstrip().endswith("THE END")
    assert "KB of output left out here" in text
    assert len(text.encode()) <= OUTPUT_HEAD + OUTPUT_TAIL + 100 < OUTPUT_LIMIT


def test_short_output_is_kept_whole():
    from launcher.docker import _OutputBuffer
    buffer = _OutputBuffer()
    buffer.add(b"one\n")
    buffer.add(b"two\n")
    assert buffer.text() == "one\ntwo\n"


def test_a_scanner_without_the_new_hooks_still_runs(env):
    trivy = env.app.state["worker"].scanners["trivy"]
    assert trivy.progress is None and trivy.output_filter is None   # Trivy has neither
    _trivy_report(env)
    kind, *_ = run_job(env, target=TARGET)
    assert kind == "result"
