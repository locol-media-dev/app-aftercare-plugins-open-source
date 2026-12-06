# SPDX-License-Identifier: Apache-2.0
"""Nuclei for the app-scanner framework (PERS-04): known problems on a running app.

- **No out-of-band calls, ever.** -no-interactsh is always set. Interactsh would send
  callbacks through ProjectDiscovery's public servers, which tells a third party what
  was scanned and what it found. The cost: blind SSRF/RCE-style checks can't confirm.
- **dos and fuzz are always excluded**; intrusive too unless the owner allows it (an
  active option, checked by the framework).
- **Templates** live in the scanner's cache volume. Before a scan, if they're older than
  a day, a short update run goes first (prepare). If that fails and there are templates
  already, the scan uses them and says from when; if there are none, it fails.
- **Tech-stack detection (-as) that recognises nothing** runs no checks and exits 0.
  parse() reads the output for that and says so, rather than letting it pass as clean.
- **A dropped target**: Nuclei skips a host after -max-host-error errors and still exits
  0. parse() fails the run in plain words (or notes it, if something was found first).
  Local apps get 300 rather than 30, because Docker Desktop's port forwarding drops a
  few percent of connections under load (measured: every full local scan stopped early).
- **Threads:** scanner.yaml asks for limits.pids 2048. Loading the checks needs more
  than the framework's default 512 at times, and Nuclei then crashes.
- **What never leaves the report folder:** request and response bodies,
  extracted-results and curl-command, which can hold tokens or page content.
"""

import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from scanner_api import Finding, Parsed, RunSpec, ScanError

REPORT = "report.jsonl"
TEMPLATES_MAX_AGE_SECONDS = 24 * 3600
SEVERITY = {"Medium and up": "medium,high,critical", "High and Critical": "high,critical",
            "Everything including info": "info,low,medium,high,critical"}
LEVELS = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}
RATE = {"Gently (50 requests a second)": "50", "Slowly (10 requests a second)": "10"}


LOCAL_HOST = "host.docker.internal"   # what the framework rewrites a local address to
LOCAL_MAX_HOST_ERRORS = 300


def _is_local(url) -> bool:
    return (urlsplit(url or "").hostname or "").lower() == LOCAL_HOST


def _templates(ctx) -> str:
    return f"{ctx.cache_path or '/cache'}/templates"


def _env(ctx) -> dict:
    return {"HOME": f"{ctx.cache_path or '/cache'}/home"}


def prepare(ctx) -> list:
    """Update the templates when they're older than a day (or have never been fetched)."""
    if ctx.prepared_at and time.time() - ctx.prepared_at < TEMPLATES_MAX_AGE_SECONDS:
        return []
    # No -disable-update-check here: with it, Nuclei 3.3.8 skipped the download and still
    # exited 0, so the framework recorded an update that never happened and every scan
    # for the next day failed with exit code 1 (no templates). The scan run keeps it.
    return [RunSpec(args=["-update-templates", "-ud", _templates(ctx), "-silent"],
                    env=_env(ctx), timeout_seconds=120)]


def build_run(ctx) -> RunSpec:
    if not ctx.url:
        raise ScanError("Nuclei needs the app's address.")
    if ctx.prepare_failed and not ctx.prepared_at:
        raise ScanError("Nuclei couldn't download its checks. Check this computer's internet connection.")
    excluded = ["dos", "fuzz"] + ([] if ctx.active_allowed and ctx.options.get("intrusive") == "Yes"
                                  else ["intrusive"])
    args = ["-u", ctx.url, "-jsonl", "-o", f"{ctx.work_path}/{REPORT}",
            "-severity", SEVERITY.get(ctx.options.get("show"), "medium,high,critical"),
            "-exclude-tags", ",".join(excluded),
            "-rate-limit", RATE.get(ctx.options.get("pace"), "50"), "-concurrency", "10",
            "-timeout", "10", "-retries", "1", "-no-interactsh", "-disable-update-check",
            # PERS-06: no -silent, and a stats line every 10 s, so the owner sees progress.
            # Result lines are dropped from the shown output (output_filter): they're in
            # the report file, and extracted values can hold tokens.
            "-ud", _templates(ctx), "-stats", "-si", "10", "-no-color"]
    if _is_local(ctx.url):
        # A local app is reached through Docker Desktop's port forwarding, which times out
        # a few percent of new connections under a sustained scan. At Nuclei's default
        # (30 errors and the host is dropped) every full scan of a local app stopped at
        # 14-29%, while the same scan straight to the container finished. The framework
        # has already checked the app answers, so allow more. Public addresses keep 30.
        args += ["-max-host-error", str(LOCAL_MAX_HOST_ERRORS)]
    if ctx.options.get("detect_stack", "Yes") == "Yes":
        args.append("-as")
    return RunSpec(args=args, env=_env(ctx))


# Nuclei's own log lines ("[INF] Templates loaded…") and its stats lines ("[0:00:10] |
# Templates: … | Requests: 20/100 (20%)") are kept; any other line starting with "[" is
# a result ("[template-id] [http] [medium] https://… [extracted]") and is dropped.
_LOG_TAG = re.compile(r"^\[(?:INF|WRN|ERR|FTL|DBG|VER)\]")
_STATS = re.compile(r"^\[\d+:\d{2}:\d{2}\]")
_PERCENT = re.compile(r"\((\d{1,3})%\)")
NO_TEMPLATES = ("Nuclei had no checks to run: downloading them failed. Check this computer's internet "
                "connection and run the check again.")
UNREACHABLE = "Nuclei couldn't reach your app. Is it still running at the address you gave?"
# -as (detect the tech stack first) runs only the checks tagged with what it recognised.
# When it recognises nothing it runs no checks at all, exits 0 and finds nothing, which
# would read as a clean result. It happened on a Streamlit app: 19 requests in all.
NOTHING_DETECTED = "could not find any templates with tech tag"
NO_STACK_MATCH = ("Nuclei didn't recognise your app's tech stack, so it ran almost no checks. "
                  "This isn't a clean result. Run it again with \"Detect my tech stack first\" "
                  "set to No to run the full set.")
# Nuclei drops a host after too many errors, prints this, and still exits 0 with whatever
# it found so far: without a check here that reads as a clean result.
GAVE_UP = re.compile(r"skipped \S+ from target list as found unresponsive (\d+) times")
_STATS_JSON = re.compile(r'^\{.*"percent":\s*"(\d{1,3})"', re.MULTILINE)


def _gave_up(output: str):
    """(errors, percent or None) when Nuclei dropped the target partway, else None."""
    match = GAVE_UP.search((output or "").lower())
    if not match:
        return None
    percents = [int(p) for p in _STATS_JSON.findall(output or "") if int(p) <= 100]
    return int(match.group(1)), (percents[-1] if percents else None)


def _gave_up_message(errors: int, percent, local: bool) -> str:
    where = f" (at {percent}%)" if percent is not None else ""
    why = (" On this computer that's usually Docker's port forwarding under load, not your app. "
           "Try the slower pace." if local else
           " Your app, or something in front of it, may be limiting requests. Try the slower pace.")
    return f"Nuclei stopped partway{where}: your app stopped answering {errors} times.{why}"


def output_filter(line: str):
    stripped = line.strip()
    if stripped.startswith("[") and not (_LOG_TAG.match(stripped) or _STATS.match(stripped)):
        return None
    return line


def progress(line: str):
    """The stats line's request percentage, which is how far through the scan it is.

    With -jsonl, Nuclei 3.3.8 prints its stats as JSON ({"percent":"17",…}), not the
    "[0:00:10] | … (17%)" line. Before the first request it says 9223372036854775808.
    """
    stripped = line.strip()
    json_stats = _STATS_JSON.match(stripped)
    if json_stats:
        value = int(json_stats.group(1))
        return value if value <= 100 else None
    if not _STATS.match(stripped):
        return None
    match = _PERCENT.search(line)
    return int(match.group(1)) if match else None


def explain_failure(outcome):
    tail = (outcome.log_tail or "").lower()
    if any(hint in tail for hint in ("no templates provided", "could not find template", "no templates found",
                                     "templates directory")):
        return NO_TEMPLATES
    if any(hint in tail for hint in ("could not connect", "connection refused", "no address found",
                                     "could not resolve")):
        return UNREACHABLE
    return None


def _reference(info: dict) -> str:
    refs = info.get("reference")
    for ref in refs if isinstance(refs, list) else [refs]:
        if isinstance(ref, str) and ref.startswith("https://"):
            return ref
    return ""


def _finding(line: dict) -> Finding:
    # Only these fields. Never request, response, extracted-results or curl-command.
    info = line.get("info") or {}
    return Finding(
        severity=LEVELS.get(str(info.get("severity", "")).lower(), "info"),
        title=str(info.get("name") or line.get("template-id") or "Known problem"),
        location=str(line.get("matched-at") or line.get("host") or ""),
        rule_id=str(line.get("template-id", "")),
        fix=str(info.get("remediation") or "See the reference for how to fix this."),
        reference_url=_reference(info) or None,
    )


def parse(report_dir: Path, ctx) -> Parsed:
    path = Path(report_dir) / REPORT
    findings = []
    if path.is_file():
        if path.stat().st_size > 50 * 1024 * 1024:
            raise ScanError("Nuclei's report was too large to read.")
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                line = json.loads(raw)
            except ValueError:
                continue
            if isinstance(line, dict):
                findings.append(_finding(line))
    notes = []
    stopped = _gave_up(getattr(ctx, "output", ""))
    if stopped:
        message = _gave_up_message(*stopped, local=_is_local(ctx.url))
        if not findings:
            raise ScanError(message)   # nothing found of a partial scan isn't a clean result
        notes.append(message + " What it found before that is below.")
    if ctx.prepare_failed and ctx.prepared_at:
        when = datetime.fromtimestamp(ctx.prepared_at, timezone.utc).strftime("%d %b %Y")
        notes.append(f"Using checks from {when}: updating them failed.")
    if (not findings and ctx.options.get("detect_stack", "Yes") == "Yes"
            and NOTHING_DETECTED in (getattr(ctx, "output", "") or "").lower()):
        notes.append(NO_STACK_MATCH)
    return Parsed(findings=findings, message=" ".join(notes))
