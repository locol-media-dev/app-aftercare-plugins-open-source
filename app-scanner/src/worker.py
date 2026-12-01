# SPDX-License-Identifier: Apache-2.0
"""The scan queue and the workers that empty it (PERS-02).

A scan arrives as a Job: core's run id, which scanner, the target and the options. The
target (the app's folder, its addresses) lives in this Job, in memory, for as long as
the run does. The store only ever records the run id (store.py), so a restart can tell
core the run was interrupted, and no app's folder or address is written to disk here.

One job, start to finish:
1. tell core it's running;
2. check the target again (targets.py): the folder must still be allowed and exist, the
   address must still be allowed, and a local app must answer, or the run is skipped;
3. a public git URL is cloned shallowly into the run's work folder by a pinned git
   image, then mounted read-only like a local folder;
4. the scanner's prepare() steps, if any (updating its checks), then its scan, each
   one container from the scanner's own image (launcher/);
5. parse, cap, report the result, or report why it failed.

What the owner sees while that happens (PERS-06, contract 1.5): a plain-words step at
each stage ("Checking your app is running", "Downloading Nuclei's checks", "Scanning"),
a percentage when the scanner can tell, and the scanner's own output (filtered by the
scanner, masked by output.py), sent at most every SEND_EVERY seconds. A failure is
explained in plain words where the scanner or the framework recognises it, and points
to the output otherwise. The framework's own log gets one line per stage of each run:
run id, scanner, stage, never a path, address or finding.

Active options (an attack, not a look) run only for a local address, or a public one
the owner said they own. Otherwise the scan runs with those options switched off and
says so.
"""

import queue
import shutil
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import httpx

import core_client
import findings
import output as scan_output
import settings
import store
import targets
from launcher.base import Box, Launcher, Outcome
from scanner_api import Context, RunSpec, Scanner, ScanError, ScanSkipped

GIT_IMAGE = "alpine/git:v2.47.2"
CLONE_LIMIT_BYTES = 200 * 1024 * 1024
CLONE_TIMEOUT_SECONDS = 180
UP_CHECK_SECONDS = 5
PASSIVE_NOTE = ("Ran passive checks only: active checks need a local address, or a public one "
                "you've said you own or may test.")
SEND_EVERY = 5.0             # seconds between progress reports to core (12 a minute at most)
OUT_OF_MEMORY = 137          # the exit code of a container the kernel killed for memory
EXPECT_SCRIPT = 'find "$1" -type f 2>/dev/null | head -n "$2" | wc -l'


def _words(seconds: float) -> str:
    seconds = int(seconds or 0)
    if seconds < 60:
        return f"{seconds} s"
    minutes, secs = divmod(seconds, 60)
    return f"{minutes} min {secs} s" if minutes < 10 and secs else f"{minutes} min"


class Progress:
    """One run's steps and output, reported to core at most every SEND_EVERY seconds.

    A report that fails is logged and dropped: progress is nice to have (core shows the
    run without it), and the scan carries on. A 409 means core thinks the run finished,
    so nothing more is sent for it.
    """

    def __init__(self, run_id: str, scanner: Optional[Scanner]):
        self.run_id = run_id
        self.scanner = scanner
        self.sections = scan_output.Sections()
        self._step: Optional[str] = None
        self._progress: Optional[int] = None
        self._last_sent = 0.0
        self._stopped = False
        self._lock = threading.Lock()

    def log(self, stage: str) -> None:
        print(f"[app-scanner] run {self.run_id[:8]} {self.scanner.id if self.scanner else '?'}: {stage}")

    def step(self, label: str, section: Optional[str] = None) -> None:
        with self._lock:
            self._step, self._progress = label, None
            if section:
                self.sections.start(section)
        self._send(force=True)

    def output(self, raw: str) -> None:
        """Called by the launcher, from its log-following thread, with everything so far."""
        line_filter = self.scanner.output_filter if self.scanner else None
        cleaned = scan_output.clean(raw, line_filter)
        with self._lock:
            self.sections.update(cleaned)
            if self.scanner and self.scanner.progress:
                for line in reversed(cleaned.splitlines()[-5:]):
                    try:
                        value = self.scanner.progress(line)
                    except Exception:
                        value = None
                    if isinstance(value, int):
                        self._progress = max(0, min(100, value))
                        break
        self._send()

    def text(self) -> str:
        with self._lock:
            return self.sections.text()

    def _send(self, force: bool = False) -> None:
        now = time.monotonic()
        with self._lock:
            if self._stopped or (not force and now - self._last_sent < SEND_EVERY):
                return
            self._last_sent = now
            step, progress, text = self._step, self._progress, self.sections.text()
        try:
            core_client.report_status(self.run_id, "running", step=step, progress=progress, output=text)
        except core_client.CoreError as e:
            if e.status == 409:
                self._stopped = True
            print(f"[app-scanner] run {self.run_id[:8]}: progress not delivered ({e.status})")


@dataclass
class Job:
    run_id: str
    scanner: str
    target: dict
    options: dict = field(default_factory=dict)
    trigger: str = "manual"


class Busy(Exception):
    pass


def choose_url(target: dict, options: dict) -> Optional[tuple]:
    """(url, is_local) to scan: the scanner's `address` option decides when both exist."""
    urls = target.get("urls") or {}
    public, local = urls.get("public"), urls.get("local")
    wanted = str(options.get("address", "")).lower()
    if wanted.startswith("local") and local:
        return local, True
    if public:
        return public, False
    if local:
        return local, True
    return None


def check_target(job: Job, scanner: Scanner) -> dict:
    """The checked, rewritten target, or TargetError. Cheap: no container, no up-check."""
    checked = {"code": None, "url": None, "url_local": False, "api_spec_url": None}
    code = job.target.get("code")
    if "code" in scanner.needs:
        if not code:
            raise targets.TargetError("This scanner needs the app's code.")
        if code.get("kind") == "local_path":
            checked["code"] = ("folder", targets.resolve_code_folder(str(code.get("value", ""))))
        elif code.get("kind") == "git_url":
            checked["code"] = ("git", targets.check_git_url(str(code.get("value", ""))))
        else:
            raise targets.TargetError("This scanner can't read that kind of code location.")
    if "url" in scanner.needs:
        chosen = choose_url(job.target, job.options)
        if chosen is None:
            raise targets.TargetError("This scanner needs the app's address.")
        checked["url"] = targets.check_url(chosen[0], local=chosen[1])
        checked["url_local"] = chosen[1]
        spec = job.target.get("api_spec_url")
        if spec:
            try:
                is_local = (targets.urlsplit(spec).hostname or "").lower() in targets.LOCAL_HOSTS
                checked["api_spec_url"] = targets.check_url(spec, local=is_local)
            except targets.TargetError:
                checked["api_spec_url"] = None
    return checked


def _is_up(url: str) -> bool:
    try:
        httpx.get(url, timeout=UP_CHECK_SECONDS, follow_redirects=False, verify=False, trust_env=False)
        return True
    except httpx.HTTPError:
        return False


def _size(path: Path) -> int:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file() and not f.is_symlink())


class Worker:
    def __init__(self, launcher: Launcher, scanners: dict):
        self.launcher = launcher
        self.scanners = scanners
        self.jobs: "queue.Queue[Job]" = queue.Queue(maxsize=settings.queue_limit())
        self._threads = []

    # ---- queueing -------------------------------------------------------------

    def submit(self, job: Job) -> None:
        try:
            self.jobs.put_nowait(job)
        except queue.Full:
            raise Busy()
        store.add_in_flight(job.run_id, job.scanner)

    def has_room(self) -> bool:
        return not self.jobs.full()

    def start(self) -> None:
        for _ in range(settings.concurrency()):
            thread = threading.Thread(target=self._loop, daemon=True)
            thread.start()
            self._threads.append(thread)

    def _loop(self) -> None:
        while True:
            job = self.jobs.get()
            try:
                self.run(job)
            finally:
                self.jobs.task_done()

    # ---- one job --------------------------------------------------------------

    def _box(self, job: Job, scanner: Scanner, work: Path, code_inside: Optional[str]) -> Box:
        limits = scanner.limits
        return Box(
            run_id=job.run_id, scanner_id=scanner.id, image=scanner.image, work_dir=str(work),
            work_path=scanner.work_path, code_inside=code_inside,
            cache_volume=f"aftercare-app-scanner-cache-{scanner.id}" if scanner.cache_path else None,
            cache_path=scanner.cache_path, memory=str(limits.get("memory", "1g")),
            cpus=float(limits.get("cpus", 1.0)), read_only_root=bool(scanner.manifest.get("read_only_root")),
            user=scanner.manifest.get("user"),
        )

    def _timeout(self, scanner: Scanner, spec: RunSpec) -> int:
        return int(spec.timeout_seconds or scanner.limits.get("timeout_seconds") or settings.max_run_seconds())

    def _clone(self, job: Job, work: Path, url: str, progress: Optional["Progress"] = None) -> str:
        if progress:
            progress.step(f"Getting your code from {targets.urlsplit(url).hostname or 'the repository'}",
                          section="Getting the code")
        box = Box(run_id=job.run_id, scanner_id="git", image=GIT_IMAGE, work_dir=str(work), work_path="/work",
                  memory="512m", cpus=1.0, user="1000:1000")
        spec = RunSpec(args=["clone", "--depth", "1", "--single-branch", "--no-tags", "--", url, "/work/src"],
                       env={"HOME": "/tmp", "GIT_TERMINAL_PROMPT": "0"})
        outcome = self.launcher.run(box, spec, CLONE_TIMEOUT_SECONDS,
                                    on_output=progress.output if progress else None)
        source = work / "src"
        if outcome.timed_out or outcome.exit_code != 0 or not source.is_dir():
            raise ScanError("Couldn't clone that git repository. Is it public?")
        if _size(source) > CLONE_LIMIT_BYTES:
            raise ScanError("That repository is larger than 200 MB, too big to scan here.")
        return str(source)

    def _prepare(self, job: Job, scanner: Scanner, box: Box, ctx: Context,
                 progress: Optional["Progress"] = None) -> None:
        if scanner.prepare is None:
            return
        if ctx.prepared_at and not self._expected_files_present(scanner, box):
            # A recent "done" mark over a cache that's missing its files: recorded by an
            # older version that trusted the exit code, or the volume was emptied since.
            # Forget the mark so prepare() runs now, instead of every scan failing until
            # the mark is a day old (PERS-06, bug 3).
            print(f"[app-scanner] {scanner.id}: prepared files are missing; preparing again")
            store.set_meta(f"{scanner.id}:prepared_at", "")
            ctx.prepared_at = None
        steps = scanner.prepare(ctx) or []
        if not steps:
            return
        if progress:
            progress.step(f"{scanner.prepare_label} (first time, or once a day)", section=scanner.prepare_label)
            progress.log("preparing")
        ok = True
        for step in steps:
            outcome = self.launcher.run(box, step, self._timeout(scanner, step),
                                        on_output=progress.output if progress else None)
            ok = ok and not outcome.timed_out and outcome.exit_code in step.accept_exit_codes
        if ok and not self._expected_files_present(scanner, box):
            # Exit code 0 isn't proof: a tool can "succeed" without downloading anything,
            # which once left Nuclei with no checks for a whole day (PERS-06, bug 2).
            print(f"[app-scanner] {scanner.id}: preparation reported success but left too few files; "
                  f"not recording it as done")
            ok = False
        if ok:
            now = time.time()
            store.set_meta(f"{scanner.id}:prepared_at", str(now))
            ctx.prepared_at = now
        else:
            ctx.prepare_failed = True

    def _expected_files_present(self, scanner: Scanner, box: Box) -> bool:
        """Whether the cache holds what scanner.yaml's `expect` says a finished prepare
        leaves. Counted by a one-line find in the scanner's own image, with only its usual
        mounts: no new mount into the framework. Unknown (no shell in the image, output
        that isn't a number) counts as present, so a quirk here never blocks a scan."""
        expect = scanner.expect
        if not expect:
            return True
        spec = RunSpec(args=["-c", EXPECT_SCRIPT, "sh", expect["path"], str(expect["min_files"])],
                       entrypoint=["sh"], timeout_seconds=60)
        outcome = self.launcher.run(box, spec, 60)
        try:
            count = int((outcome.output or "").strip().splitlines()[-1].strip())
        except (ValueError, IndexError):
            print(f"[app-scanner] {scanner.id}: couldn't count prepared files; trusting the exit code")
            return True
        return count >= expect["min_files"]

    @staticmethod
    def failure_message(scanner: Scanner, outcome: Outcome) -> str:
        """Why a scan stopped, in plain words (PERS-06)."""
        if outcome.timed_out:
            took = f" ({_words(outcome.seconds)})" if outcome.seconds else ""
            return f"Took too long{took}. Try a smaller folder, or a quicker setting."
        if outcome.exit_code == OUT_OF_MEMORY:
            return "The check ran out of memory. Try a smaller folder, or a quicker setting."
        if scanner.explain_failure is not None:
            try:
                explained = scanner.explain_failure(outcome)
            except Exception:
                explained = None
            if explained:
                return str(explained)[:300]
        return f"{scanner.name} stopped with an error. What it printed is under Technical details."

    def run(self, job: Job) -> None:
        scanner = self.scanners.get(job.scanner)
        work = settings.work_dir() / job.run_id
        notes = []
        progress = Progress(job.run_id, scanner)
        try:
            store.mark_running(job.run_id)
            core_client.report_status(job.run_id, "running")
            progress.log("started")
            if scanner is None:
                raise ScanError("That scanner isn't installed any more.")
            checked = check_target(job, scanner)
            if checked["url"] and checked["url_local"]:
                original = choose_url(job.target, job.options)[0]
                progress.step(f"Checking your app is running at {original}")
                if not _is_up(checked["url"]):
                    raise ScanSkipped(f"Your app wasn't running at {original}.")

            work.mkdir(parents=True, exist_ok=True)
            work.chmod(0o777)  # scan images run as their own users; see the README
            code_inside = None
            if checked["code"] and checked["code"][0] == "folder":
                code_inside = checked["code"][1].inside
            elif checked["code"]:
                code_inside = self._clone(job, work, checked["code"][1], progress)

            options = dict(job.options)
            active_allowed = checked["url_local"] or bool(job.target.get("owner_confirmed"))
            if "url" not in scanner.needs:
                active_allowed = True  # nothing is attacked: the code is only read
            if scanner.active_requested(options) and not active_allowed:
                options = scanner.passive_options(options)
                notes.append(PASSIVE_NOTE)

            prepared = store.get_meta(f"{scanner.id}:prepared_at")
            ctx = Context(run_id=job.run_id, options=options, url=checked["url"],
                          api_spec_url=checked["api_spec_url"], app_kind=str(job.target.get("app_kind", "unknown")),
                          has_code=code_inside is not None, active_allowed=active_allowed,
                          work_path=scanner.work_path, cache_path=scanner.cache_path,
                          prepared_at=float(prepared) if prepared else None)
            box = self._box(job, scanner, work, code_inside)
            if self.launcher.needs_pull(scanner.image):
                progress.step(f"Downloading {scanner.name} (first time only)")
            self._prepare(job, scanner, box, ctx, progress)

            spec = scanner.build_run(ctx)
            progress.step("Scanning", section="Scanning")
            progress.log("scanning")
            outcome = self.launcher.run(box, spec, self._timeout(scanner, spec), on_output=progress.output)
            if not outcome.timed_out and outcome.exit_code not in spec.accept_exit_codes and scanner.fallback:
                retry = scanner.fallback(outcome, ctx)
                if retry is not None:
                    progress.step(str(scanner.manifest.get("fallback_label") or "Trying again a different way"),
                                  section="Trying again")
                    outcome = self.launcher.run(box, retry, self._timeout(scanner, retry),
                                                on_output=progress.output)
                    spec = retry
            if outcome.timed_out or outcome.exit_code not in spec.accept_exit_codes:
                raise ScanError(self.failure_message(scanner, outcome))

            progress.step("Reading the results")
            parsed = scanner.parse(work, ctx)
            summary, rows, truncated = findings.prepare(parsed.findings)
            if parsed.message:
                notes.append(parsed.message)
            core_client.report_result(job.run_id, summary, rows, truncated,
                                      parsed.version or scanner.image.split("/")[-1].split("@")[0],
                                      " ".join(notes), output=progress.text())
            progress.log(f"finished ({len(rows)} found)")
        except ScanSkipped as e:
            self._report(job.run_id, "skipped", str(e), progress)
        except targets.TargetError as e:
            # At schedule time a folder that's gone, or an address no longer allowed, is a
            # skip, not a failure: the owner may simply have moved it.
            self._report(job.run_id, "skipped" if job.trigger == "schedule" else "failed", str(e), progress)
        except ScanError as e:
            self._report(job.run_id, "failed", str(e), progress)
        except core_client.CoreError as e:
            print(f"[app-scanner] run {job.run_id}: core refused a report ({e.status} {e.detail})")
        except Exception as e:
            print(f"[app-scanner] run {job.run_id}: unexpected {type(e).__name__}")
            self._report(job.run_id, "failed", "The check failed unexpectedly. The app-scanner log has the "
                                               "details.", progress)
        finally:
            shutil.rmtree(work / "src", ignore_errors=True)  # never keep a cloned copy of the code
            store.remove_in_flight(job.run_id)

    @staticmethod
    def _report(run_id: str, status: str, message: str, progress: Optional[Progress] = None) -> None:
        if progress is not None:
            # Short reasons only: never the message itself, which can name a folder or address.
            progress.log(status)
        try:
            core_client.report_status(run_id, status, message,
                                      output=progress.text() if progress is not None else None)
        except core_client.CoreError as e:
            print(f"[app-scanner] run {run_id}: couldn't report {status} ({e.status} {e.detail})")


def clean_old_reports(now: Optional[float] = None) -> int:
    """Delete run work folders older than APP_SCANNER_REPORT_DAYS. Returns how many."""
    now = time.time() if now is None else now
    removed = 0
    root = settings.work_dir()
    if not root.is_dir():
        return 0
    for folder in root.iterdir():
        try:
            if folder.is_dir() and now - folder.stat().st_mtime > settings.report_days() * 86400:
                shutil.rmtree(folder, ignore_errors=True)
                removed += 1
        except OSError:
            continue
    return removed
