# app-scanner: scanners for the apps you're building

Personal edition (Docker Compose). Apache-2.0. Story: PERS-02. Needs App Aftercare
core with plugin contract **1.4** (CORE-55 … CORE-58: My Apps and app-scanner plugins).

Add it to your Compose install and **🧩 My Apps** appears in App Aftercare. Describe an app
once (where its code is, where it runs), choose scanners, and run them now or on a
schedule. Each scan runs in **its own container**, from that scanner's official image,
and the results come back to My Apps.

It ships four scanner plugins, each a folder next to this one:

| Scanner | Folder | Checks | Default |
|---|---|---|---|
| Trivy | [`app-scanner-trivy`](../app-scanner-trivy/) | Vulnerable packages, leaked secrets, risky config in your code | High and Critical, fixable only; run now, then weekly |
| Nuclei | [`app-scanner-nuclei`](../app-scanner-nuclei/) | Known exposures and CVEs on your running app | Non-intrusive, 50 req/s, no out-of-band calls; run now, then weekly |
| ZAP | [`app-scanner-zap`](../app-scanner-zap/) | How your web app responds: headers, cookies, leaks | Baseline (passive), real browser for SPAs; run now only |
| Opengrep | [`app-scanner-opengrep`](../app-scanner-opengrep/) | Security mistakes in your own code, with GitLab's SAST rules | Medium and up, test folders skipped; run now, then weekly |

## ⚠️ Read this first: it can start containers

To run each scan in its own container, the framework talks to Docker through
`app-scanner-docker`, a socket proxy that allows containers, images, networks and
volumes and nothing else. **That is still close to root on this computer**: whoever
controls the framework can start a container with any folder of the host mounted. What
keeps it to scans is this code:

- the image is the scanner's own pinned image (`scanner.yaml`), never one from a request;
- the only mounts are your app's folder **read-only** at `/src`, the run's work folder,
  and the scanner's own cache volume;
- no privileges (`cap_drop: ALL`, `no-new-privileges`), memory and CPU limits, a
  deadline, and the container is removed afterwards;
- scan containers join their own network, `aftercare-app-scanner-targets`, which none of
  App Aftercare's services are on. App Aftercare's own ports on this computer are refused.

The framework publishes no port, only core can call it (signed calls), and the proxy
sits on an internal network shared with the framework alone. Only add it if you're
comfortable with that, on a machine that's yours.

## Set-up

**The easy way (PERS-12):**
1. Download the App Aftercare release **with plugins**.
2. Run its installer (`install.ps1` on Windows, `bash install.sh` on Linux and Mac).
3. Say yes to app-scanner (the default).

It asks for a folder with code to scan and your time zone, pulls the published image
(`ghcr.io/locol-media/app-aftercare-plugins-open-source/app-scanner:<version>`: the
bundle's copy of this folder is pinned to it, PERS-15) and starts everything, using this folder's [aftercare-install.yaml](./aftercare-install.yaml).
It also merges this plugin's settings with any other plugin's for you (the section
"Running it next to another plugin" below). More folders: add `APP_SCANNER_ROOT_2` / `_3`
to `.env` and run the installer again.

**No folder yet?** Pressing Enter at the folder question, or installing with `-Yes`, shares
none. Websites and public git URLs still work, but checks on a folder here can't run. The
installer's summary then lists app-scanner as "needs attention", and My Apps says the same
(PERS-19). To share one, run the installer again with `-Reconfigure` (`bash install.sh
--reconfigure`) and give the folder your code is in.

**By hand:**

1. Check this repository out inside core's compose folder, as `plugins/`:
   `deploy/compose/plugins/app-scanner/…`.
2. In core's `deploy/compose/.env`:

   ```sh
   COMPOSE_FILE=docker-compose.yml:plugins/app-scanner/compose/docker-compose.app-scanner.yml
   # Windows: separate with ; (or set COMPOSE_PATH_SEPARATOR=:)
   APP_SCANNER_REPO_DIR=./plugins
   # Folders code scans may read (up to three). Your apps' folders must be inside one.
   APP_SCANNER_ROOT_1=/home/me/code          # or C:\Users\me\code on Windows
   TZ=Europe/London                          # schedules run in this time zone
   ```
3. `docker compose up -d --build`. Core logs `app-scanner: … app scanner`, and **🧩 My
   Apps** is at the top of App Aftercare's sidebar.
4. Optional but recommended: `sh plugins/app-scanner/scripts/pin-images.sh` prints each
   image's digest. Add `@sha256:…` to each `scanner.yaml` (and the proxy and git images)
   after you've reviewed that version.

Changing `APP_SCANNER_ROOT_*` needs `docker compose up -d` (they're mounts). Changing
an app's folder in My Apps doesn't: every scan uses the folder saved at that moment.

**📁 Browse…** beside *Folder path on this computer* (with a 2.1 core) is answered by
this framework (`scanner.folders`). It lists `APP_SCANNER_ROOT_*`, then the folders
inside whichever one you open. It shows folder names only, never files, and skips
dot-folders, `node_modules`, `__pycache__`, `venv`, and links that lead out of the
root. Each folder goes through the same check a scan gets, so you can only pick a
folder a scan can read. With no roots set, it says how to share one.

### Local apps

A local address (`http://localhost:3000`) is reached as `host.docker.internal` from the
scan containers. **On Linux, start your dev server on `0.0.0.0`**, not `127.0.0.1`, or
the containers can't reach it (Docker Desktop on Mac and Windows forwards either). If
the app isn't running when a scan starts, the run is **skipped** ("Your app wasn't
running at …"), not failed.

## How a scan runs

1. You press **▶ Run now** (or a schedule is due). Core sends `scan.requested`; the
   framework checks the scanner, the folder (it must be inside a root, exist, and not
   link outside it) and the address, and queues it (one at a time; 20 waiting at most).
2. A worker tells core it's running, checks the local app is up, clones a public git URL
   if that's where the code is (shallow, 200 MB at most, then deleted), runs the
   scanner's preparation (Nuclei's template update) and then the scan, each a container.
3. The scanner's parser reads its report, the framework caps and sorts the findings, and
   reports them to core. Raw reports stay in `data/app-scanner/work/<run>/` for 7 days.
   **They may contain sensitive text** (Trivy masks secrets, but treat them with care).

**Active checks** (Nuclei's intrusive templates, ZAP's full scan) attack the target.
They run only for a local address, or for a public one you said, in the app survey,
you own or may test. Otherwise the scan runs with them off and says so.

**Schedules** live in core; this framework keeps the clock. After downtime a missed
schedule runs once, soon after start. A restart fails any scan that was in flight
("Cut short: the scanning service restarted… Run it again."); nothing about an app is written to disk here except run
ids and timers.

## What you see while it runs

PERS-06. With core's contract 1.5 (CORE-62), each check's row in My Apps shows what's
happening:
- **A step:** "Checking your app is running at …", "Downloading Trivy (first time
  only)", "Downloading Nuclei's checks (first time, or once a day)", "Scanning",
  "Reading the results".
- **How long it's been running.**
- **A progress bar,** for Nuclei, from its stats line.

Opening the run (📄) shows the scanner's own output under **Technical details**:
- Secrets are hidden before it leaves this framework.
- Nuclei's result lines are dropped, because they're in the report.

A failure says why in plain words where the framework recognises it:
- no checks downloaded;
- the app not reachable;
- out of memory;
- too slow.

Anything else points to that output. A download that "succeeds" without leaving any
files behind is treated as failed, so it's tried again on the next scan instead of a day
later.

Against a contract 1.4 core, all of this is simply not shown. The plain failure messages
still are.

`docker compose logs app-scanner` has one line per stage of each run. It shows the run
id, the scanner and the stage, never a folder, an address or a finding:

```
[app-scanner] run 3c64b9e4 nuclei: started
[app-scanner] run 3c64b9e4 nuclei: preparing
[app-scanner] run 3c64b9e4 nuclei: scanning
[app-scanner] run 3c64b9e4 nuclei: failed
```

## Running it next to another plugin

The installer does this for you. By hand: core reads exactly one `plugins.yaml`, and each
plugin's override mounts its own. To run this with the Claude Code plugin, make one file
with both entries, mount that one, and name both hosts:

```yaml
# e.g. ./plugins-config/plugins.yaml in core's compose folder
plugins:
  - { name: claude-code, url: "http://claude-code:8080/hook", contract: "^2.0",
      signing_secret_file: claude-code.signing,
      llm_provider: { timeout_seconds: 170, default_when_ready: true } }
  - { name: app-scanner, url: "http://app-scanner:8080/hook", contract: "^2.0",
      signing_secret_file: app-scanner.signing, api_token_file: app-scanner.token, app_scanner: {} }
```

and in a small override of your own, last in `COMPOSE_FILE`:

```yaml
services:
  aftercare:
    environment:
      AFTERCARE_PLUGINS_ALLOW_HTTP_HOSTS: claude-code,app-scanner
    volumes:
      - ./plugins-config:/plugins-config:ro
```

## Turning it off

Take the override out of `COMPOSE_FILE` and `docker compose up -d`. Core is exactly as
before: no My Apps. Your saved apps stay in core and come back if you add it again.
`docker volume ls --filter label=aftercare.app-scanner` lists the scanners' cache volumes
if you want them gone too.

## Limits

- Personal edition only. A cloud version needs Kubernetes Jobs behind the same
  launcher interface, proof that a user owns a URL, and a NetworkPolicy.
- DNS rebinding: a public address is checked when the scan starts, and the scanner
  looks it up again. A hostile name could answer differently the second time.
- Public git repositories only; private code works as a local folder.
- No authenticated scans (logins, tokens) yet.
- Image versions are pinned by tag in this repository; pin digests yourself (above).

## Development

```sh
uv sync && uv run pytest     # the framework and the four scanners; no Docker, no core
```

Switching scanners on or off, adding one, or removing one: [docs/security-scanners.md](docs/security-scanners.md).
Writing another scanner: [docs/writing-a-scanner.md](docs/writing-a-scanner.md).
