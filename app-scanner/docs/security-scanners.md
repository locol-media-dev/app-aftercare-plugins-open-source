# Security scanners: what they are, and how to add or remove one

This guide is for the person who runs an App Aftercare install with Docker Compose. It
covers:

- the security scanners that come with the app-scanner plugin;
- how to switch one on or off;
- how to add a new one;
- how to remove one completely;
- what happens to apps, settings, schedules and results when you do.

Setting up the plugin itself is in the [README](../README.md). Writing the code for a new
scanner is in [writing-a-scanner.md](writing-a-scanner.md).

## 1. How the pieces fit

There are three layers. Each is added and removed in its own way.

| Layer | What it is | Where it lives | How you add or remove it |
|---|---|---|---|
| **The framework** | One plugin service, `app-scanner`. Core talks to it, and it starts the scan containers. With it, **🧩 My Apps** appears in App Aftercare | `app-scanner/` in this repository | The Compose override in `COMPOSE_FILE` (README, "Set-up" and "Turning it off") |
| **A scanner plugin** | One folder, `app-scanner-<id>/`: a `scanner.yaml` (what it is, its image, questions and defaults) and a `scanner.py` (how to run it and read its report) | Next to `app-scanner/` | Built into the framework's image, and loaded when its id is in `APP_SCANNER_PLUGINS` (sections 3 to 5) |
| **A scanner on an app** | A scanner ticked for one app in My Apps, with its options and schedule | Core's database, per user | The app's **🛡️ Scanners** tab in App Aftercare (section 6) |

Core never knows a scanner by name. It asks the framework what scanners it offers each
time the Scanners tab opens (the list is cached for 5 minutes). So adding or removing a
scanner plugin means changing the framework's image or settings. Core needs no change.

**Each scan runs in its own container**, from the scanner's own pinned image. The scanner
plugin chooses only the command line. The framework chooses the image (from
`scanner.yaml`), the mounts, the network, the limits and the privileges (none).

## 2. The scanners that come with it

| Scanner | Id | Looks at | Finds | Default settings | Attacks? |
|---|---|---|---|---|---|
| **Trivy** | `trivy` | Your **code** (a folder, or a public git URL) | Packages with known security holes, secrets left in the code, risky settings in Dockerfiles, Kubernetes and Terraform files | High and Critical only, fixable only. Run now, then weekly on Monday 09:00 | Never. It only reads the folder, mounted read-only |
| **Nuclei** | `nuclei` | Your **running app**, from outside | Known exposures: an open `.env` or `.git`, admin and debug pages, default logins, known CVEs | Medium and up, tech-stack detection on, 50 requests/second, intrusive checks off, no third-party callbacks. Run now, then weekly on Wednesday 09:00 when the app has a public address | Only if you allow intrusive checks, and only for a local app or one you said you own |
| **ZAP** | `zap` | Your **running web app**, explored like a visitor | Missing security headers, unsafe cookies, error pages that leak details, mixed content. A full scan also tries SQL injection and XSS | Baseline (looks, doesn't touch), a real browser for single-page apps, 2 minutes of exploring, Medium and up. Run now only, no schedule | Only in **Full** mode, and only for a local app or one you said you own |
| **Opengrep** | `opengrep` | Your **code** (a folder, or a public git URL) | Security mistakes in the code you wrote: injection, `eval`, weak crypto, TLS checks off, unsafe deserialisation. Uses GitLab's open SAST rules | Medium and up, test folders skipped. Run now, then weekly on Tuesday 09:00. The first run downloads Opengrep and the rules (about 170 MB), each checked against a pinned SHA-256 or commit | Never. It only reads the folder, mounted read-only |

Each scanner's README has the details: its image and version, every option, what it
never copies into a finding, and its limits.

- [`app-scanner-trivy`](../../app-scanner-trivy/README.md)
- [`app-scanner-nuclei`](../../app-scanner-nuclei/README.md)
- [`app-scanner-zap`](../../app-scanner-zap/README.md)
- [`app-scanner-opengrep`](../../app-scanner-opengrep/README.md) (also: which of GitLab's rule folders it uses, and their licences)

**What every scanner shares:**

- **Findings hold no sensitive text.** A finding is a severity, a title, a location, a
  rule id, a fix and a reference link. Secret values, code lines and request or
  response bodies are never copied in.
- **Raw reports may hold sensitive text.** Each run's raw report stays in
  `data/app-scanner/work/<run>/` for 7 days, so treat that folder with care.
- **Scans are kept apart from App Aftercare.** Scan containers join their own network,
  `aftercare-app-scanner-targets`, which none of App Aftercare's services are on. App Aftercare's own ports
  are refused.
- **Images are downloaded, not bundled.** Each image is pulled from its official
  registry the first time it's needed. It isn't shipped with this repository.

## 3. Switch a scanner that's included on or off

All four scanners are always in the framework's image. `APP_SCANNER_PLUGINS` decides
which of them load. With it unset, all four load.

In core's `deploy/compose/.env`, for example to offer Trivy and ZAP but not Nuclei:

```sh
APP_SCANNER_PLUGINS=trivy,zap
```

Then run `docker compose up -d`. No rebuild is needed, because it's a setting, not a
change to the image.

- **To check it worked:** the framework logs any id it couldn't find (`scanner 'x' not
  found …; left out`). Within 5 minutes, the Scanners tab lists only the scanners you
  named.
- **To switch one back on:** add its id back and run `docker compose up -d`. Each
  app's saved settings for it are still there (section 7), so it comes back as it was.

## 4. Add a new scanner

You need a scanner plugin folder. Either you write one ([writing-a-scanner.md](writing-a-scanner.md)),
or someone else has, under a licence you're happy with.

1. **Review it before you add it.** A scanner plugin can't choose its own mounts, network
   or privileges, but it does choose:
   - the image that runs against your code and your app;
   - the command line;
   - what goes into findings.

   Read its `scanner.yaml` and `scanner.py`. Make sure the image is pinned to a version
   (`:latest` is refused) and ideally to a digest (`@sha256:…`).
2. **Put the folder next to the others**, as `app-scanner-<id>/`. The `<id>` must match
   the `id:` in its `scanner.yaml`: lower-case letters, digits and `-`, at most 40.
3. **Copy it into the image.** Add a line to `app-scanner/Dockerfile`, next to the
   others:

   ```dockerfile
   COPY --chown=app:app app-scanner-<id> ./scanners/app-scanner-<id>
   ```
4. **Include its tests.** Add `"../app-scanner-<id>/tests"` to `testpaths` in
   `app-scanner/pyproject.toml`, then run them:

   ```sh
   cd app-scanner && uv run pytest
   ```

   They need neither Docker nor core.
5. **Switch it on.** Add its id to `APP_SCANNER_PLUGINS` in core's `.env`. If you never
   set that variable, set it now, listing every scanner you want, for example
   `trivy,nuclei,zap,opengrep,<id>`. The default lists only the four that come with it.
6. **Rebuild and restart:** `docker compose up -d --build`.
7. **Pin its image (optional, recommended):** run `sh plugins/app-scanner/scripts/pin-images.sh`.
   It prints the digest of every scanner's image. After you've reviewed that version,
   add `@sha256:…` to its `scanner.yaml` and rebuild.

Within 5 minutes, the new scanner appears in every app's **🛡️ Scanners** tab, with its
explanation, options and defaults. It's off for every app until a user ticks it.

If it doesn't appear:

- check the framework's log (`docker compose logs app-scanner`). A `scanner.yaml` that
  doesn't load is logged with the reason, and that scanner is left out;
- a scanner whose image isn't pinned by digest still loads, with a warning in the log.

## 5. Remove a scanner completely

1. **Take its id out of `APP_SCANNER_PLUGINS`** and run `docker compose up -d`. From
   here on it isn't offered, and the framework refuses any scan for it.
2. **Optionally, take it out of the image:**
   - delete its `COPY` line from `app-scanner/Dockerfile`;
   - delete its entry from `testpaths` in `app-scanner/pyproject.toml`;
   - delete its folder;
   - run `docker compose up -d --build`.

   Step 1 alone is enough to stop it. This step tidies up.
3. **Optionally, free the disk space:**
   - its image: `docker image rm <image from its scanner.yaml>`;
   - its cache volume, if it had one (Trivy's database, Nuclei's checks, Opengrep's binary and rules):

     ```sh
     docker volume ls --filter label=aftercare.app-scanner
     docker volume rm aftercare-app-scanner-cache-<id>
     ```

   Without the cache, the scanner downloads its database again if you ever add it back.

To remove **every** scanner and My Apps itself, take the framework's override out of
`COMPOSE_FILE` instead (README, "Turning it off"). Core is then exactly as it was
without plugins.

## 6. Add or remove a scanner for one app (in App Aftercare)

This is what a user does. It doesn't change what's installed.

- **To add one:** open **🧩 My Apps**, choose the app, open **🛡️ Scanners**, and tick
  the scanner. Its options start at their defaults. Choose whether to **run it now** and
  whether to run it **daily or weekly**, then save.
  - A scanner that needs something the app doesn't have is shown but can't be ticked,
    with the reason. For example, Trivy and Opengrep need code, and Nuclei and ZAP need an address.
    Add the missing answer in the app's **About** tab.
- **To remove one:** untick it and save. Its schedule stops, and the framework drops
  its timer. Its past results stay in **📊 Results** and **History** until they age out.
  Only the last 20 runs per scanner are kept.
- **To delete an app:** open its **🧩 About** tab, then **🗑️ Delete app**. That removes its settings,
  schedules and results, and tells the framework to drop its timers.

## 7. What happens to apps and results when a scanner is removed

| What | What happens |
|---|---|
| The user's apps | Unchanged. Apps belong to core, not to a scanner |
| The scanner's settings on each app | **Kept.** The Scanners tab shows the scanner as "No longer available" with its saved options and schedule. It can't be switched on. If you add the scanner back, they work again as they were |
| Past runs and findings | Kept, and still shown in Results and History |
| **Run now** | Refused with "No longer available" |
| **Schedules** | **Paused.** The framework keeps no timer for a scanner it doesn't load, so no runs start and nothing fails. Core still holds the schedule, so it resumes if you add the scanner back |

**Switching it off for good.** While a removed scanner is still switched on for an app,
its box in the Scanners tab has a ticked **Keep it switched on for this app**. To switch
it off, untick that and save. This deletes its schedule in core and tells the
framework. The options stay saved, but it won't come back on by itself if the scanner
returns.

**If you add the scanner back,** its schedules resume at the next framework restart, or
within an hour, when the framework next reads core's schedules.

## 8. Things to keep in mind

- **One framework, many scanners.** Every scanner shares the framework's queue: one scan
  at a time (`APP_SCANNER_CONCURRENCY`, 4 at most), and 20 waiting at most.
- **The time zone is set once**, with `TZ` in core's `.env`. It's used by the
  framework's clock and shown next to schedules in My Apps.
- **Allowed folders are for the whole install.** `APP_SCANNER_ROOT_1` … `_3` limit the
  folders every code scanner may read. A new scanner can't widen them.
- **Active checks follow one rule for all scanners.** An option a scanner marks as
  `active_options` only runs against a local address, or a public one the user said
  they own or may test. Otherwise the scan runs with it off, and says so.
- **Personal edition only.** This framework starts containers through Docker on your own
  machine. A hosted version would need a different launcher (Kubernetes Jobs) and proof
  that a user owns the address they scan.
