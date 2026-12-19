# App Aftercare: personal-edition plugins

Open-source plugins for the **personal (self-hosted, Docker Compose)** edition of
App Aftercare. They're licensed Apache-2.0 unless a plugin's own folder says
otherwise.

**Decision (2026-11-15):** a personal install may run open-source plugins, through a
Compose override each plugin ships. This replaces the 2026-10-10 decision that only
the cloud uses plugins. Core is unchanged: with `AFTERCARE_PLUGINS_ENABLED` unset it
behaves exactly as if plugins didn't exist, and taking a plugin's override out of
`COMPOSE_FILE` returns it to that.

## Install App Aftercare with these plugins

This is the recommended way to install App Aftercare: it includes the security checks
(**🧩 My Apps**).

Download **`app-aftercare-<core>-plugins-<version>.zip`** (or `.tar.gz` on Linux) from
this repository's [releases](https://github.com/locol-media/app-aftercare-plugins-open-source/releases/latest)
(PERS-11). It is core's own release package with this repository added as `plugins/`.
Extract it and run the installer:
- **Windows:** `powershell -ExecutionPolicy Bypass -File install.ps1`;
- **Linux, Mac:** `bash install.sh`.

The installer offers each plugin (**Install it?** defaults to yes) and asks its few
questions:
- **app-scanner** (the security checks) is **pulled** as a published image (PERS-15).
- **claude-code** is **built on your computer**, because its image downloads Anthropic's
  Claude Code CLI, which can't be redistributed. The installer then walks you through
  signing in to Claude once.

Running it again refreshes the install and keeps your answers, data and sign-ins.

The installer is core's (CORE-66). It finds plugins by their `aftercare-install.yaml`
(CORE-67), so it names none.

## Releases (PERS-16)

`.github/workflows/release-bundle.yml` builds and pushes the app-scanner image
(`ghcr.io/<this repo>/app-scanner:<version>`), builds the bundle, pins the bundle's
app-scanner to that image (`tools/pin_bundle_images.py`), and attaches both archives. It
runs:
- **when core is released**: core's release workflow sends `core-released` (CORE-72). This
  repository's release `vX.Y.Z` is created for core `X.Y.Z`, with the same version;
- **when a release is published here** (a plugins-only fix): built on the core release
  named in `CORE_VERSION`;
- **by hand**: built, not pushed or published; the archives are the run's artifact.

The repository copy always builds locally (`aftercare-app-scanner:local`), so a clone and
`local-docker/sync-plugins.ps1` work as before. Only the bundle pulls.

This repository is published as
[locol-media/app-aftercare-plugins-open-source](https://github.com/locol-media/app-aftercare-plugins-open-source),
from the private working copy in `locol-media-dev`, the same way as core.

| Plugin | What it does | Contract | Story |
|---|---|---|---|
| [claude-code](./claude-code/) | Writes your drafts with Claude Code on your own Claude subscription. It becomes your default LLM once signed in | `^2.0` (LLM providers) | PERS-01 |
| [app-scanner](./app-scanner/) | The app-scanner framework: adds **🧩 My Apps** and runs each scan in its own container, now or on a schedule. **It can start containers on your machine**; read its README first | `^2.0` (app scanners) | PERS-02 |
| [app-scanner-trivy](./app-scanner-trivy/) | Scanner plugin: vulnerable packages, leaked secrets and risky config in your code | via app-scanner | PERS-03 |
| [app-scanner-nuclei](./app-scanner-nuclei/) | Scanner plugin: known exposures and CVEs on your running app | via app-scanner | PERS-04 |
| [app-scanner-zap](./app-scanner-zap/) | Scanner plugin: how your web app responds (headers, cookies, leaks); passive by default | via app-scanner | PERS-05 |
| [app-scanner-opengrep](./app-scanner-opengrep/) | Scanner plugin: security mistakes in your own code (Opengrep with GitLab's SAST rules) | via app-scanner | PERS-13 |

## Rules every plugin here follows

- **Docker Compose and nothing else:**
  - data under `./data`;
  - Bifrost off;
  - one owner;
  - the plugin's service on the Compose network with no published port;
  - core reaching it over plain http only because the override names it in
    `AFTERCARE_PLUGINS_ALLOW_HTTP_HOSTS`. Loopback is always refused.
- **Built against the published contract.** That's core's `plugin-contract/`
  (Apache-2.0), vendored into the plugin's `contract/` folder. A plugin never reads
  core's source, imports core, or touches core's databases or files.
- **Self-contained folder:**
  - `README.md`, `plugin.yaml` (manifest), `src/`, `tests/` (hermetic, replaying the
    contract fixtures);
  - a `Dockerfile`, built locally from the repository, and published to GHCR for the
    bundle when the plugin can be redistributed (app-scanner, not claude-code);
  - `compose/` holding the override and the `plugins.yaml` entry.
- **Third-party software it needs** that can't be redistributed (a vendor's CLI, for
  example) is downloaded at image build, on the owner's machine, and listed in the
  manifest's `third_party`.

See core's `docs/plugins.md`, §15 (LLM providers) and §16 (running plugins on Compose).
