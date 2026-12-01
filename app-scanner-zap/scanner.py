# SPDX-License-Identifier: Apache-2.0
"""ZAP for the app-scanner framework (PERS-05): its packaged scan scripts.

- Baseline (default): zap-baseline.py. Spider plus passive rules only.
- API: zap-api-scan.py against the app's OpenAPI description, passive unless a full scan
  is allowed too.
- Full (an active option): zap-full-scan.py. Attacks; the framework allows it only for
  a local address or a public one the owner said they own.

ZAP's exit codes 1 and 2 mean "warnings" and "failures found", which for us is a normal
result, and -I stops warnings failing it anyway. Exit code 3 (or no report) is an error.

One finding per alert type, not per URL: the first URL, plus "and N more pages".
What never leaves the report folder: evidence, otherinfo, param values and any request
or response content, which can hold session cookies and page text.
"""

import json
from pathlib import Path

from findings import first_https, strip_html
from scanner_api import Finding, Parsed, RunSpec, ScanError

REPORT = "report.json"
RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}
MINUTES = {"1 minute": 1, "2 minutes": 2, "5 minutes": 5}
FULL_TIMEOUT_SECONDS = 3600
BASELINE_MAX_MINUTES = 15
SPA_NOTE = ("ZAP only saw your start page. If this is a single-page app, set 'Use a real "
            "browser' to Yes.")


def _browser(ctx) -> bool:
    choice = ctx.options.get("browser", "Same as the app survey says")
    if choice == "Yes":
        return True
    if choice == "No":
        return False
    return ctx.app_kind == "spa"


def build_run(ctx) -> RunSpec:
    if not ctx.url:
        raise ScanError("ZAP needs the app's address.")
    mode = ctx.options.get("mode", "Baseline: look, don't touch")
    minutes = MINUTES.get(ctx.options.get("explore_minutes"), 2)
    common = ["-J", REPORT, "-I"]
    if mode.startswith("API"):
        if not ctx.api_spec_url:
            raise ScanError("The API scan needs an API description URL in the app survey.")
        return RunSpec(args=["zap-api-scan.py", "-t", ctx.api_spec_url, "-f", "openapi", *common],
                       accept_exit_codes=(0, 1, 2))
    if mode.startswith("Full") and ctx.active_allowed:
        args = ["zap-full-scan.py", "-t", ctx.url, "-m", str(minutes), "-T", "50", *common]
        if _browser(ctx):
            args.append("-j")
        return RunSpec(args=args, accept_exit_codes=(0, 1, 2), timeout_seconds=FULL_TIMEOUT_SECONDS)
    args = ["zap-baseline.py", "-t", ctx.url, "-m", str(minutes), "-T", str(BASELINE_MAX_MINUTES), *common]
    if _browser(ctx):
        args.append("-j")
    return RunSpec(args=args, accept_exit_codes=(0, 1, 2))


def _finding(alert: dict) -> Finding:
    # Only these fields. Never evidence, otherinfo, param or attack.
    instances = alert.get("instances") or []
    location = str((instances[0] or {}).get("uri", "")) if instances else ""
    more = max(len(instances), int(alert.get("count") or 0)) - 1
    if location and more > 0:
        location = f"{location} and {more} more page{'s' if more != 1 else ''}"
    return Finding(
        severity=RISK.get(str(alert.get("riskcode", "0")), "info"),
        title=str(alert.get("name") or alert.get("alert") or "Web app weakness"),
        location=location,
        rule_id=str(alert.get("pluginid", "")),
        fix=strip_html(alert.get("solution", "")),
        reference_url=first_https(alert.get("reference", "")) or None,
    )


def parse(report_dir: Path, ctx) -> Parsed:
    path = Path(report_dir) / REPORT
    if not path.is_file():
        raise ScanError("ZAP didn't write a report.")
    if path.stat().st_size > 50 * 1024 * 1024:
        raise ScanError("ZAP's report was too large to read.")
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        raise ScanError("ZAP's report couldn't be read.")
    findings, pages = [], set()
    show_all = ctx.options.get("show") == "Everything"
    for site in report.get("site") or []:
        for alert in site.get("alerts") or []:
            for instance in alert.get("instances") or []:
                pages.add(str((instance or {}).get("uri", "")))
            finding = _finding(alert)
            if show_all or finding.severity in ("critical", "high", "medium"):
                findings.append(finding)
    message = SPA_NOTE if len(pages) <= 1 and not _browser(ctx) else ""
    return Parsed(findings=findings, message=message, version=str(report.get("@version", "")))
