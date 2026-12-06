# SPDX-License-Identifier: Apache-2.0
"""Trivy for the app-scanner framework (PERS-03): `trivy fs` on the app's code at /src.

Findings, and what never leaves the report folder. Trivy's JSON includes, for a secret,
the matched line (masked) and the surrounding code. None of that is copied: a secret
finding says which kind of secret, in which file, on which line, and what to do. The
raw report stays in the run's work folder for the framework's retention period.
"""

import json
from pathlib import Path

from scanner_api import Finding, Parsed, RunSpec, ScanError

# Trivy matches --skip-dirs against the path from /src, so a bare "node_modules" only
# skips /src/node_modules. "**/" makes each one skip at any depth (and at the top too):
# without it a project with FrontEnd/node_modules and BackEnd/.venv has Trivy reading
# tens of thousands of installed files, secret-scanning each one.
SKIP_DIRS = ",".join(f"**/{d}" for d in ("node_modules", ".git", ".venv", "venv", "dist", "build", ".next"))
SCANNERS = {"Vulnerable packages": "vuln", "Secrets": "secret", "Risky config": "misconfig"}
SEVERITY = {"Serious only (High and Critical)": "HIGH,CRITICAL", "Medium and up": "MEDIUM,HIGH,CRITICAL",
            "Everything": "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL"}
LEVELS = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "info"}
REPORT = "report.json"
ROTATE = ("Remove it from the code, rotate the key (it may already be in your git history), "
          "and load it from an environment variable or a secret store instead.")
NO_LOCKFILES = "No lockfiles found, so package checks were skipped. Commit your lockfile."
SHOWN = {"Serious only (High and Critical)": "High and Critical problems",
         "Medium and up": "Medium, High and Critical problems",
         "Everything": "problems of every severity"}
DB_FAILURE_HINTS = ("failed to download", "db error", "unable to initialize", "oci artifact")


def _args(ctx, skip_db_update: bool = False) -> list:
    chosen = ctx.options.get("look_for") or list(SCANNERS)
    scanners = ",".join(SCANNERS[c] for c in chosen if c in SCANNERS) or "vuln,secret,misconfig"
    args = ["fs", "/src", "--scanners", scanners,
            "--severity", SEVERITY.get(ctx.options.get("show"), "HIGH,CRITICAL"),
            "--skip-dirs", SKIP_DIRS, "--format", "json", "--output", f"{ctx.work_path}/{REPORT}",
            # No --quiet (PERS-06): Trivy's log lines (the database download, "Number of
            # language-specific files", "Detected config files") are what the owner sees
            # under Technical details. Findings still go only to the report file, and
            # TRIVY_NO_PROGRESS keeps download progress bars out of the output.
            "--cache-dir", ctx.cache_path or "/cache", "--timeout", "10m"]
    if ctx.options.get("fixable_only", "Yes") == "Yes":
        args.append("--ignore-unfixed")
    if skip_db_update:
        args.append("--skip-db-update")
    return args


def build_run(ctx) -> RunSpec:
    if not ctx.has_code:
        raise ScanError("Trivy needs the app's code.")
    return RunSpec(args=_args(ctx), env={"TRIVY_NO_PROGRESS": "true", "HOME": "/tmp"})


NO_DATABASE = ("Trivy couldn't download its vulnerability database. Check this computer's internet "
               "connection, then run the check again.")


def explain_failure(outcome):
    """A failure in plain words (PERS-06), or None for the framework's own wording."""
    tail = (outcome.log_tail or "").lower()
    if any(hint in tail for hint in DB_FAILURE_HINTS):
        return NO_DATABASE
    if "permission denied" in tail:
        return "Trivy couldn't read some of the app's folder. Check the folder's permissions."
    return None


def fallback(outcome, ctx):
    """The database download failed: try once more with the cached database, if any."""
    tail = (outcome.log_tail or "").lower()
    if any(hint in tail for hint in DB_FAILURE_HINTS):
        return RunSpec(args=_args(ctx, skip_db_update=True), env={"TRIVY_NO_PROGRESS": "true", "HOME": "/tmp"})
    return None


def _vulnerability(target: str, v: dict) -> Finding:
    package, installed = v.get("PkgName", "?"), v.get("InstalledVersion", "")
    fixed = v.get("FixedVersion") or ""
    title = f"{package} {installed}: {v.get('Title') or v.get('VulnerabilityID', 'known vulnerability')}"
    fix = (f"Upgrade {package} to {fixed.split(',')[0].strip()} or later." if fixed
           else f"No fixed version of {package} yet. Watch for one, or replace the package.")
    return Finding(severity=LEVELS.get(v.get("Severity", ""), "info"), title=title, location=target,
                   rule_id=v.get("VulnerabilityID", ""), fix=fix, reference_url=v.get("PrimaryURL"))


def _secret(target: str, s: dict) -> Finding:
    # Never Match, Code or any line content: only what kind, where, and what to do.
    line = s.get("StartLine")
    location = f"{target}:{line}" if line else target
    return Finding(severity=LEVELS.get(s.get("Severity", ""), "high"),
                   title=f"Possible {s.get('Title') or s.get('RuleID', 'secret')} in code",
                   location=location, rule_id=s.get("RuleID", ""), fix=ROTATE)


def _misconfig(target: str, m: dict) -> Finding:
    line = (m.get("CauseMetadata") or {}).get("StartLine")
    location = f"{target}:{line}" if line else target
    return Finding(severity=LEVELS.get(m.get("Severity", ""), "info"),
                   title=m.get("Title") or m.get("ID", "Risky setting"), location=location,
                   rule_id=m.get("AVDID") or m.get("ID", ""), fix=m.get("Resolution", ""),
                   reference_url=m.get("PrimaryURL"))


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def coverage(lockfiles: int, config_files: int, ctx) -> str:
    """One line saying what Trivy looked at, so "nothing found" can't pass for "all clear".

    Trivy's report lists every lockfile and config file it read, clean or not, so those
    are counted. It lists a file for secrets only when it found one, so for secrets the
    honest claim is that the code was searched, not how much of it. Paths stay out: the
    result already names files where there are findings, and a count is enough here.
    """
    wanted = ctx.options.get("look_for") or list(SCANNERS)
    notes, checked = [], []
    if "Vulnerable packages" in wanted:
        if lockfiles:
            checked.append(_count(lockfiles, "lockfile"))
        else:
            notes.append(NO_LOCKFILES)
    if "Risky config" in wanted:
        checked.append(_count(config_files, "config file"))
    if "Secrets" in wanted:
        checked.append("the code for secrets")
    if checked:
        listed = checked[0] if len(checked) == 1 else ", ".join(checked[:-1]) + " and " + checked[-1]
        shown = SHOWN.get(ctx.options.get("show"), SHOWN["Serious only (High and Critical)"])
        if ctx.options.get("fixable_only", "Yes") == "Yes":
            shown += " that have a fix"
        notes.append(f"Checked {listed}. Showing {shown}.")
    return " ".join(notes)


def parse(report_dir: Path, ctx) -> Parsed:
    path = Path(report_dir) / REPORT
    if not path.is_file():
        raise ScanError("Trivy didn't write a report.")
    if path.stat().st_size > 50 * 1024 * 1024:
        raise ScanError("Trivy's report was too large to read.")
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        raise ScanError("Trivy's report couldn't be read.")
    findings, lockfiles, config_files = [], set(), set()
    for result in report.get("Results") or []:
        target = str(result.get("Target", ""))
        if result.get("Class") == "lang-pkgs":
            lockfiles.add(target)
        elif result.get("Class") == "config":
            config_files.add(target)
        findings += [_vulnerability(target, v) for v in result.get("Vulnerabilities") or []]
        findings += [_secret(target, s) for s in result.get("Secrets") or []]
        findings += [_misconfig(target, m) for m in result.get("Misconfigurations") or []
                     if m.get("Status", "FAIL") == "FAIL"]
    return Parsed(findings=findings, message=coverage(len(lockfiles), len(config_files), ctx),
                  version="")
