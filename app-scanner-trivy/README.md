# app-scanner-trivy: Trivy for My Apps

A scanner plugin for the [app-scanner framework](../app-scanner/) (PERS-03). Apache-2.0.
[Trivy](https://trivy.dev) is Apache-2.0; its image (`aquasec/trivy`) is pulled at scan
time and not redistributed.

**Checks your code, not your running app:** vulnerable packages (from your lockfiles),
secrets left in the code, and risky settings in Dockerfiles, Kubernetes, Terraform and
similar files. Needs the app's code: a folder inside an allowed root, or a public git URL.

| Option | Default |
|---|---|
| What should it look for? | Vulnerable packages, Secrets, Risky config |
| Which problems should it show? | Serious only (High and Critical) |
| Only show problems that have a fix? | Yes (`--ignore-unfixed`) |
| When | Run now, then weekly (Monday 09:00) |

Command: `trivy fs /src --scanners … --severity … [--ignore-unfixed] --skip-dirs
node_modules,.git,.venv,venv,dist,build,.next --format json --cache-dir /cache --timeout 10m`.
Read-only root filesystem; the code is mounted read-only.

- **Database:** kept in the volume `aftercare-app-scanner-cache-trivy`. Trivy updates it
  itself; the first scan downloads it. If a download fails, the scan tries once more
  with the cached database.
- **Secrets:** a secret finding says which kind, in which file, on which line, and to
  **rotate it**. Trivy's matched line and code context are never copied into findings
  (a test checks).
- **What was checked:** every result says what Trivy looked at and which problems it
  shows, for example "Checked 1 lockfile, 1 config file and the code for secrets.
  Showing High and Critical problems that have a fix." So a clean result from two files
  doesn't look like a clean bill of health for a whole folder. Counts only, no paths.
- **No lockfile:** the result says so. Commit yours. Trivy needs the lock
  (`package-lock.json`, `composer.lock`, `uv.lock` …), not just `package.json` or
  `composer.json`.
- **What you see (PERS-06):** Trivy runs without `--quiet`, so its own log lines (the
  database download, how many lockfiles and config files it found) appear under
  Technical details in My Apps. Findings still go only to the report file. If the
  database download fails and there's no saved copy, the run says so in plain words.

The image is pinned by tag (`scanner.yaml`). Pin the digest you reviewed
(`app-scanner/scripts/pin-images.sh`): scanner tools are high-value supply-chain targets.
