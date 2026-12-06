# Writing a scanner plugin

A scanner plugin is one folder, `app-scanner-<id>/`, next to `app-scanner/`. The
framework loads it when `<id>` is in `APP_SCANNER_PLUGINS`. You write two files; the
framework does everything that touches Docker, core, the queue and the clock.

```
app-scanner-example/
├── scanner.yaml     what it is and how it's set up
├── scanner.py       how to run it and read its report
├── tests/           recorded reports and hermetic tests
├── README.md
└── LICENSE
```

Add a `COPY` line for it to `app-scanner/Dockerfile` and its tests folder to
`app-scanner/pyproject.toml`.

## scanner.yaml

```yaml
id: example                      # ^[a-z0-9-]{1,40}$, and the folder's suffix
name: Example
category: Security
image: example/scanner:1.2.3     # pinned: a tag, ideally @sha256:…; never :latest
needs: [url]                     # code, url, or both
read_only_root: false            # true if the image only writes to /work, /cache, /tmp
work_path: /work                 # where the run's work folder is mounted
user: null                       # "uid:gid" to override the image's user
cache: { path: /cache }          # optional: a volume of its own, kept between runs
limits: { memory: 1g, cpus: 1.0, timeout_seconds: 900 }
# limits.pids: processes AND threads, default 512, at most 4096. Raise it if the tool
# crashes with "pthread_create failed" (Go starts a thread per blocking file read).

summary: "One line, shown beside the name."
explanation: |
  What it checks, what it doesn't, and how long it takes. Plain text.
not_checked: "One line shown under a clean result."

questions:                       # core's question-set format: text_input, selectbox,
  - id: depth                    # multiselect, conditional_on
    type: selectbox
    question: "How deep?"
    options: ["Quick", "Thorough"]
defaults:
  options: { depth: Quick }
  run_now: true
  schedule: { kind: weekly, day: mon, time: "09:00" }   # or {kind: "off"}

active_options:                  # choices that attack the target
  - question: depth
    values: [Thorough]
```

`address` is a special question id: with values starting "Public" or "Local", it picks
which of the app's addresses to scan when it has both.

## scanner.py

```python
from scanner_api import Finding, Parsed, RunSpec, ScanError

def build_run(ctx) -> RunSpec:
    # ctx.url (rewritten for the container), ctx.api_spec_url, ctx.has_code (code at /src),
    # ctx.options, ctx.active_allowed, ctx.app_kind, ctx.work_path, ctx.cache_path
    return RunSpec(args=["scan", ctx.url, "--json", f"{ctx.work_path}/report.json"])

def parse(report_dir, ctx) -> Parsed:
    # ctx.output: what the scan printed (its first 8 KB and last 48 KB), for what the tool
    # says but doesn't write to its report. Read what you wrote under report_dir.
    # Return Finding objects with ONLY:
    # severity, title, location, rule_id, fix, reference_url.
    return Parsed(findings=[...], message="", version="")

# Optional:
def prepare(ctx) -> list:            # steps before the scan, e.g. updating checks.
    return []                        # ctx.prepared_at: when they last all succeeded
def fallback(outcome, ctx):          # a second try after a failed exit code, or None
    return None

# Optional, so the owner can see what's happening (PERS-06):
def output_filter(line):             # what of one output line may be shown; None drops it
    return line                      # (drop lines that repeat findings or extracted values)
def progress(line):                  # a percentage from one output line, or None
    return None
def explain_failure(outcome):        # why it failed, in plain words, or None
    return None                      # outcome.log_tail / log_head: its last / first 40 lines
                                     # (a crash says why at the start, then dumps its state)
```

And in `scanner.yaml`, optionally:

```yaml
prepare_label: "Downloading the checks"     # the step shown while prepare() runs
expect: {path: templates, min_files: 100}   # prepare() only counts as done when the cache
                                            # holds this many files under path
fallback_label: "Trying again with the saved database"
```

Raise `ScanError("…")` to fail a run with that message, or `ScanSkipped("…")` when
the target simply wasn't there.

### What the owner sees

The people reading this aren't technical. The framework reports a plain step at each
stage ("Checking your app is running", your `prepare_label`, "Scanning", "Reading the
results") and sends what your scanner prints, filtered by `output_filter` and then
masked, every 5 seconds, so it appears under **Technical details** in My Apps. Make
your tool print progress, not just findings: drop `--quiet`/`-silent`-style flags, keep
progress bars off, and write findings to the report file.

### Progress

The progress bar in My Apps comes from one of two places:

- **Measured**, when your tool prints how far it is. Write `progress(line)` to read the
  percentage from one output line (Nuclei's `{"percent":"17",…}` stats line). It's
  called with each new line as output arrives, and a measured value always wins.
- **Estimated**, for everything else. The framework times each successful scan,
  separately for each scanner and each set of options (a short hash of them, in its
  own store). The next run's step reads "Scanning (usually about 3 min)", and the bar
  fills in from the time so far against the median of the last five, never past 95%
  until the scan ends. A first run has no history, so it shows "Scanning" and no bar,
  unless `scanner.yaml` gives a starting guess:

  ```yaml
  typical_seconds: 120     # optional: the estimate before any scan has been timed
  ```

Check what your tool prints before writing `progress()`: Trivy and Opengrep print no
percentage without a terminal, and ZAP 2.16's scripts (its Automation Framework) print
only "Job … started/finished" lines, so all three use the estimate.

When it fails, `explain_failure` turns the output into a sentence ("Nuclei had no checks
to run: downloading them failed"). Without one, the owner sees "‹Scanner› stopped with
an error. What it printed is under Technical details." Write `summary`, `explanation`
and `not_checked` for people too: core's AI reading of each run quotes them.

### Rules

- **Never copy secret values, code snippets, request or response bodies** into a
  finding, **or let them through `output_filter`**. Titles and locations quote the
  scanned repo or site already; that's enough. Test it with a recorded report and a
  recorded console output that contain one.
- **Respect `ctx.active_allowed`.** The framework switches active options off when the
  target isn't confirmed, but your command builder is the last word: don't attack when
  it's false.
- **No out-of-band services** that send data about the target to a third party, unless
  the owner turns it on and the README says what it sends.
- **Keep the parser defensive**: reports are untrusted input from a tool that read
  untrusted input. Cap what you read (the framework caps what you return).

What you can't do, by design: choose another image, add mounts, change the network,
ask for privileges or reach the host. `RunSpec` has no fields for any of them.
