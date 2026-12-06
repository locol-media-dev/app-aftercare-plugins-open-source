# SPDX-License-Identifier: Apache-2.0
"""Opengrep with GitLab's SAST rules, for the app-scanner framework (PERS-13).

`opengrep scan` reads the app's code at /src and matches it against GitLab's open SAST
rules. Three choices worth knowing:

- **No official image, so no image to trust for Opengrep itself.** Opengrep publishes
  static, Cosign-signed binaries on GitHub and nothing on a registry; the Docker Hub
  images are third-party repackages. So the container is alpine/git (pinned, and the
  framework's own clone image) and prepare() downloads the binary into the cache volume,
  refusing it unless its SHA-256 matches the one pinned in scanner.yaml. Cosign isn't
  in the image; the pinned digest is what was reviewed, which is the stronger check.
- **Rules are copied, not pointed at.** GitLab's repository mixes rules with
  non-rule YAML (mappings/, CI files) and duplicate rules (qa/fixtures/), so
  `--config <clone>` would fail or double-count. prepare() copies only rule-*.yml
  files from the folders scanner.yaml lists. rules/gitlab is under GitLab's EE
  licence and is never listed. The clone's commit must match the pinned one: a tag
  can be moved, a commit can't.
- **Nothing is sent anywhere by the scan.** Rules come from a local folder, so there's
  no registry lookup (`--config auto` would send the project's URL to Semgrep's
  registry). Opengrep never runs a version check. The metrics variables are set off
  as well, in case a future version reads them.

What never leaves the report folder: Opengrep's JSON has the matched code for each
result (`extra.lines`). None of it is copied. A finding is the rule's own description,
the file and line, the rule id, the rule's guidance and its CWE link.
"""

import json
from pathlib import Path

import yaml

from scanner_api import Finding, Parsed, RunSpec, ScanError

REPORT = "report.json"
MANIFEST = yaml.safe_load((Path(__file__).resolve().parent / "scanner.yaml").read_text(encoding="utf-8"))
OPENGREP, RULES = MANIFEST["opengrep"], MANIFEST["rules"]
# One folder per pair of pins. Matches scanner.yaml's expect.path (a test checks).
PIN = f"opengrep-{OPENGREP['version'].lstrip('v')}_sast-rules-{RULES['tag']}"

SKIP_DIRS = ["node_modules", ".git", ".venv", "venv", "dist", "build", ".next", "vendor", "target",
             ".nuxt", ".svelte-kit", "coverage", ".cache"]
TEST_DIRS = ["test", "tests", "__tests__", "spec", "testdata"]
LEVELS = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}
# GitLab's rules all say WARNING today and carry the real level in security-severity;
# this is the fallback for a rule that doesn't.
ENGINE_LEVELS = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
SHOW = {"Medium and up": ("critical", "high", "medium"),
        "Serious only (High and Critical)": ("critical", "high"),
        "Everything": ("critical", "high", "medium", "low", "info")}
SHOWN = {"Medium and up": "Medium, High and Critical problems",
         "Serious only (High and Critical)": "High and Critical problems",
         "Everything": "problems of every severity"}
ENV = {"HOME": "/tmp", "SEMGREP_SEND_METRICS": "off", "OPENGREP_SEND_METRICS": "off", "NO_COLOR": "1"}
# Opengrep exits non-zero whenever its report lists an error, even one that cost
# nothing: one of GitLab's ~580 rules not loading in this Opengrep version (a C# rule
# in v2.10.2) gives exit 2 after a complete scan. So the exit code only says "look at
# the report", and parse() decides: no report, or nothing scanned with errors listed,
# is a failure; otherwise the findings stand and the coverage note names what was
# missed. Above this range is a signal (137 out of memory, killed): still a failure.
ACCEPT_EXIT_CODES = tuple(range(0, 16))

# Runs in alpine/git with sh. Every value arrives as an argument, never pasted into the
# script. Each failure prints one plain sentence: the framework shows a prepare step's
# output under Technical details, but doesn't pass it to explain_failure(). Idempotent: a finished binary or rule folder is left alone.
PREPARE_SCRIPT = r'''
set -eu
pin="$1"; version="$2"; base="$3"; sum_x86="$4"; sum_arm="$5"; repo="$6"; tag="$7"; commit="$8"
shift 8
dir="/cache/$pin"
mkdir -p "$dir/bin"
if [ ! -x "$dir/bin/opengrep" ]; then
  case "$(uname -m)" in
    x86_64|amd64) asset=opengrep_linux_x86; sum="$sum_x86" ;;
    aarch64|arm64) asset=opengrep_linux_aarch64; sum="$sum_arm" ;;
    *) echo "Opengrep has no download for this processor ($(uname -m))."; exit 3 ;;
  esac
  echo "Downloading Opengrep $version ($asset)"
  rm -f "$dir/bin/opengrep.part"
  if ! wget -q -O "$dir/bin/opengrep.part" "$base/$version/$asset"; then
    echo "Downloading Opengrep failed."; rm -f "$dir/bin/opengrep.part"; exit 4
  fi
  if ! echo "$sum  $dir/bin/opengrep.part" | sha256sum -c -s -; then
    echo "The Opengrep download did not match the reviewed version (SHA-256), so it was deleted."; rm -f "$dir/bin/opengrep.part"; exit 5
  fi
  chmod 755 "$dir/bin/opengrep.part"
  mv "$dir/bin/opengrep.part" "$dir/bin/opengrep"
fi
if [ ! -f "$dir/rules/.complete" ]; then
  echo "Downloading GitLab's SAST rules $tag"
  clone="/cache/.clone"
  rm -rf "$clone" "$dir/rules"
  if ! git -c advice.detachedHead=false clone --quiet --depth 1 --single-branch --branch "$tag" -- "$repo" "$clone"; then
    echo "Downloading GitLab's rules failed."; rm -rf "$clone"; exit 6
  fi
  if [ "$(git -C "$clone" rev-parse HEAD)" != "$commit" ]; then
    echo "GitLab's rules at $tag are not the reviewed commit, so they were deleted."; rm -rf "$clone"; exit 7
  fi
  for folder in "$@"; do
    [ -d "$clone/$folder" ] || continue
    (cd "$clone" && find "$folder" -type f -name 'rule-*.yml') | while read -r file; do
      mkdir -p "$dir/rules/$(dirname "$file")"
      cp "$clone/$file" "$dir/rules/$file"
    done
  done
  cp "$clone/LICENSE" "$dir/rules/LICENSE" 2>/dev/null || true
  rm -rf "$clone"
  count=$(find "$dir/rules" -type f -name 'rule-*.yml' | wc -l)
  echo "Copied $count rules"
  touch "$dir/rules/.complete"
fi
# Older pins: free their space (the binary alone is about 160 MB).
for old in /cache/opengrep-*; do
  [ "$old" = "$dir" ] || rm -rf "$old"
done
'''

NOT_READY = ("Opengrep or GitLab's rules couldn't be made ready: a download failed, or didn't match "
             "the version this plugin was reviewed with. Technical details says which. Check this "
             "computer's internet connection, then run the check again.")


def prepare(ctx) -> list:
    """Download the binary and the rules, once per pair of pins.

    Skipped once done: the framework checks expect.path (the pin folder) before trusting
    that, so a bumped pin or an emptied volume prepares again."""
    if ctx.prepared_at:
        return []
    sums = OPENGREP["sha256"]
    return [RunSpec(args=["-c", PREPARE_SCRIPT, "sh", PIN, OPENGREP["version"], OPENGREP["download"],
                          sums["x86_64"], sums["aarch64"], RULES["repository"], RULES["tag"],
                          RULES["commit"], *RULES["folders"]],
                    entrypoint=["sh"], env={"HOME": "/tmp", "GIT_TERMINAL_PROMPT": "0"},
                    timeout_seconds=600)]


def _pin_dir(ctx) -> str:
    return f"{(ctx.cache_path or '/cache').rstrip('/')}/{PIN}"


def build_run(ctx) -> RunSpec:
    if not ctx.has_code:
        raise ScanError("Opengrep needs the app's code.")
    if ctx.prepare_failed and not ctx.prepared_at:
        raise ScanError(NOT_READY)
    skip = SKIP_DIRS + (TEST_DIRS if ctx.options.get("skip_tests", "Yes") == "Yes" else [])
    # --json with --output: findings, with their code lines, go only to the report file.
    # What's printed (and shown under Technical details) is Opengrep's own log.
    args = ["scan", "--config", f"{_pin_dir(ctx)}/rules", "--json", "--output", f"{ctx.work_path}/{REPORT}",
            "--timeout", "30", "--max-target-bytes", "1000000", "--jobs", "1",
            # Every file in the folder, not only what git lists: code the owner (or their
            # AI builder) just wrote isn't committed yet, and that's the code most worth
            # checking. The cost is that gitignored output gets read too, which is why
            # SKIP_DIRS names the usual build and cache folders.
            "--no-git-ignore"]
    for folder in skip:
        args += ["--exclude", folder]
    args.append("/src")
    return RunSpec(args=args, env=dict(ENV), entrypoint=[f"{_pin_dir(ctx)}/bin/opengrep"],
                   accept_exit_codes=ACCEPT_EXIT_CODES)


def explain_failure(outcome):
    """A failure in plain words (PERS-06), or None for the framework's own wording."""
    lowered = (outcome.log_tail or "").lower()
    if "invalid rule" in lowered or "invalid configuration" in lowered or "rule parse error" in lowered:
        return ("One of GitLab's rules couldn't be read by this version of Opengrep. "
                "What it printed is under Technical details.")
    if "permission denied" in lowered:
        return "Opengrep couldn't read some of the app's folder. Check the folder's permissions."
    return None


def _severity(extra: dict) -> str:
    label = str((extra.get("metadata") or {}).get("security-severity") or "").strip().lower()
    if label in LEVELS:
        return LEVELS[label]
    return ENGINE_LEVELS.get(str(extra.get("severity", "")).upper(), "info")


def _cwe_url(metadata: dict):
    cwe = metadata.get("cwe")
    first = cwe[0] if isinstance(cwe, list) and cwe else cwe
    number = str(first or "").upper().removeprefix("CWE-").split(":")[0].strip()
    return f"https://cwe.mitre.org/data/definitions/{number}.html" if number.isdigit() else None


def _path(raw: str) -> str:
    path = str(raw or "")
    for prefix in ("/src/", "src/"):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path


def _finding(result: dict):
    extra = result.get("extra") or {}
    metadata = extra.get("metadata") or {}
    severity = _severity(extra)
    check_id = str(result.get("check_id", ""))
    rule_id = check_id.rsplit(".", 1)[-1]
    line = (result.get("start") or {}).get("line")
    path = _path(result.get("path"))
    # Never extra.lines, extra.fix or the metavariable values: they are the app's code.
    # extra.message is the rule's own text (what's wrong and how to fix it).
    return Finding(severity=severity, title=str(metadata.get("shortDescription") or rule_id or "Security pattern"),
                   location=f"{path}:{line}" if line else path, rule_id=rule_id,
                   fix=str(extra.get("message") or ""), reference_url=_cwe_url(metadata))


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def coverage(scanned: int, errors: int, ctx, rule_errors: int = 0) -> str:
    """What was read, so "nothing found" can't pass for "all clear". Counts, no paths.

    Says plainly when a rule didn't load: that's a problem with the rules, not the app,
    and without it "What happened" reads the log's errors as a failed scan."""
    shown = SHOWN.get(ctx.options.get("show"), SHOWN["Medium and up"])
    if not scanned:
        return ("Found no files in a language these rules cover (Python, JavaScript/TypeScript, Java, "
                "Kotlin, Go, C, C#, Scala, PHP, Ruby, Swift, Objective-C), so nothing was checked.")
    note = (f"The scan finished. Checked {_count(scanned, 'file')} with GitLab's SAST rules {RULES['tag']}. "
            f"Showing {shown}.")
    if errors:
        note += f" Opengrep couldn't fully read {_count(errors, 'file')}; Technical details has more."
    if rule_errors:
        verb = "wasn't" if rule_errors == 1 else "weren't"
        note += (f" {_count(rule_errors, 'rule')} {verb} understood by this version of Opengrep and "
                 f"{'was' if rule_errors == 1 else 'were'} left out: a problem with the rules, not with your app.")
    return note


def parse(report_dir: Path, ctx) -> Parsed:
    path = Path(report_dir) / REPORT
    if not path.is_file():
        raise ScanError("Opengrep didn't write a report.")
    if path.stat().st_size > 50 * 1024 * 1024:
        raise ScanError("Opengrep's report was too large to read.")
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        raise ScanError("Opengrep's report couldn't be read.")
    wanted = SHOW.get(ctx.options.get("show"), SHOW["Medium and up"])
    findings = [f for f in (_finding(r) for r in report.get("results") or [] if isinstance(r, dict))
                if f.severity in wanted]
    scanned = len((report.get("paths") or {}).get("scanned") or [])
    errors = [e for e in report.get("errors") or [] if isinstance(e, dict)]
    errored = {str(e.get("path")) for e in errors if e.get("path")}
    # An error with no file is about a rule (or the whole run), not about the app's code.
    rule_errors = sum(1 for e in errors if not e.get("path") and "rule" in str(e.get("type", "")).lower())
    if not scanned and not report.get("results") and any(not e.get("path") for e in errors):
        # Exit codes are accepted wholesale (ACCEPT_EXIT_CODES), so a run that stopped
        # early must be caught here, not reported as "no files in a language".
        raise ScanError("Opengrep stopped before it checked any files. What it printed is under "
                        "Technical details.")
    return Parsed(findings=findings, message=coverage(scanned, len(errored), ctx, rule_errors),
                  version=f"Opengrep {OPENGREP['version']}, GitLab SAST rules {RULES['tag']}")
