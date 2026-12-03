# app-scanner-opengrep: Opengrep with GitLab's SAST rules, for My Apps

A scanner plugin for the [app-scanner framework](../app-scanner/) (PERS-13). Apache-2.0.

**Reads your own code for security mistakes:** building SQL or shell commands from
input, `eval`, weak crypto or random numbers, TLS checks turned off, unsafe
deserialisation and similar patterns. Needs the app's code: a folder inside an allowed
root, or a public git URL. Trivy covers packages and secrets. This scanner covers the
code you wrote.

| Option | Default |
|---|---|
| Which problems should it show? | Medium and up |
| Skip test folders? | Yes (`test`, `tests`, `__tests__`, `spec`, `testdata`) |
| When | Run now, then weekly (Tuesday 09:00) |

Command: `opengrep scan --config /cache/<pin>/rules --json --output /work/report.json
--timeout 30 --max-target-bytes 1000000 --jobs 1 --exclude node_modules … /src`. The code
is mounted read-only.

## Where Opengrep and the rules come from

Nothing is bundled. Both are downloaded the first time the scanner runs, into its cache
volume `aftercare-app-scanner-cache-opengrep` (about 170 MB), and are kept until a pin changes.

- **Opengrep** ([github.com/opengrep/opengrep](https://github.com/opengrep/opengrep),
  LGPL-2.1) publishes no official container image, only static binaries on its GitHub
  releases. So the scan runs in `alpine/git` (the framework's own clone image, pinned),
  and the first run downloads the release binary for this computer's processor
  (x86_64 or arm64). **The download is used only if its SHA-256 matches the one pinned
  in `scanner.yaml`.** Otherwise it's deleted and nothing is scanned. Cosign isn't in the
  image, so the signature isn't checked; the pinned digest is the version that was
  reviewed. The Docker Hub "opengrep" images are third-party repackages and aren't used.
- **GitLab's SAST rules** ([gitlab.com/gitlab-org/security-products/sast-rules](https://gitlab.com/gitlab-org/security-products/sast-rules))
  are cloned at the pinned tag. **They're used only if the commit matches the pinned
  one.** Only `rule-*.yml` files from the folders listed in `scanner.yaml` are copied.
  The repository's mapping files, CI files and QA copies of rules are left behind,
  because they would break or double-count a scan.

Updating either means editing `scanner.yaml` (`opengrep.version` and both `sha256`, or
`rules.tag` and `rules.commit`) **and** `expect.path` to match. A test checks they agree.
Review an update like a code change. The next run downloads the new pins and deletes the
old ones.

## Rule licences

GitLab licenses its rules folder by folder. This scanner downloads them at scan time
for the owner's own use on their own computer, and never redistributes them.

| Folder | Licence | Used |
|---|---|---|
| `c`, `csharp`, `go`, `java`, `javascript`, `python`, `scala` | MIT (GitLab) | Yes |
| `rules/lgpl` (Java, JavaScript, Kotlin, Objective-C, Swift; from mobsfscan) | LGPL-3.0 | Yes |
| `rules/lgpl-cc` (Java, JavaScript, PHP, Python, Ruby, …; from semgrep-rules) | LGPL-2.1 with the Commons Clause (no selling a product or service whose value comes substantially from them) | Yes |
| `rules/gitlab` | GitLab Enterprise Edition licence: production use needs a GitLab subscription | **Never** |

If you redistribute this plugin with the rules inside it, or offer it as a paid service,
the Commons Clause and the EE licence matter. Check with counsel first. Removing
`rules/lgpl-cc` from `rules.folders` drops PHP and Ruby coverage.

## What a finding holds, and what it never holds

- **Kept:** the rule's own description as the title, the file and line, the rule id,
  the rule's guidance as the fix, and a CWE link. Severity comes from the rule's
  `security-severity` (Critical/High/Medium/Low/Info). A rule without one falls back to
  Opengrep's level (ERROR → High, WARNING → Medium, INFO → Low).
- **Never copied:** the matched code (`extra.lines`), suggested replacements and
  matched values. They're the app's own code, and can hold secrets. They stay in the
  raw report in the run's work folder for the framework's retention period. A test
  checks this.
- **What was checked:** every result says how many files Opengrep read and which
  problems it shows, for example "Checked 214 files with GitLab's SAST rules v2.10.2.
  Showing Medium, High and Critical problems." When no file is in a language the rules
  cover, it says so rather than reporting a clean result. Files Opengrep couldn't parse
  are counted. Counts only, no paths.

## Nothing is sent anywhere by a scan

The rules come from a local folder, so there's no registry lookup. (`--config auto`
would send the project's URL to Semgrep's registry, and it isn't used.) Opengrep 2.x
never runs a version check, and the metrics variables are set to `off` as well. The
only network use is the first-run download from github.com and gitlab.com.

## Limits

- A pattern match is a lead, not proof. Expect some findings that are safe in context.
- Not checked against a real Opengrep run yet: whether all of sast-rules v2.10.2 loads
  in Opengrep 2.1.0 (GitLab tests its rules against Semgrep), and whether the 2.x
  binary needs to write outside `HOME` and `/tmp` (so the root filesystem isn't
  read-only, unlike Trivy's). If a rule can't be read, the run fails with "One of
  GitLab's rules couldn't be read by this version of Opengrep", and Technical details
  shows which rule.
- The first run's step reads "Downloading Opengrep and GitLab's rules (first time, or once
  a day)". The "once a day" comes from the framework's wording, but this scanner only
  downloads again when a pin changes.
- One rule may run for at most 30 s per file, and files over 1 MB are skipped.

The `alpine/git` image is pinned by tag. Pin the digest you reviewed
(`app-scanner/scripts/pin-images.sh`), here and in the framework's `GIT_IMAGE`.
