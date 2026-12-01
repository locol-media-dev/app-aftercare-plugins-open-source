# App Aftercare: personal-edition plugins

Open-source plugins for the **personal (self-hosted, Docker Compose)** edition of
App Aftercare. They're licensed Apache-2.0 unless a plugin's own folder says
otherwise.

**Decision (2026-11-15):** a personal install may run open-source plugins, through a
Compose override each plugin ships. This replaces the 2026-10-10 decision that only
the cloud uses plugins. Core is unchanged: with `AFTERCARE_PLUGINS_ENABLED` unset it
behaves exactly as if plugins didn't exist, and taking a plugin's override out of
`COMPOSE_FILE` returns it to that.

| Plugin | What it does | Contract | Story |
|---|---|---|---|
| [claude-code](./claude-code/) | Writes your drafts with Claude Code on your own Claude subscription. It becomes your default LLM once signed in | `^2.0` (LLM providers) | PERS-01 |
| [app-scanner](./app-scanner/) | The app-scanner framework: adds **🧩 My Apps** and runs each scan in its own container, now or on a schedule. **It can start containers on your machine**; read its README first | `^2.0` (app scanners) | PERS-02 |
| [app-scanner-trivy](./app-scanner-trivy/) | Scanner plugin: vulnerable packages, leaked secrets and risky config in your code | via app-scanner | PERS-03 |
| [app-scanner-nuclei](./app-scanner-nuclei/) | Scanner plugin: known exposures and CVEs on your running app | via app-scanner | PERS-04 |
| [app-scanner-zap](./app-scanner-zap/) | Scanner plugin: how your web app responds (headers, cookies, leaks); passive by default | via app-scanner | PERS-05 |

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
  - a `Dockerfile` built locally;
  - `compose/` holding the override and the `plugins.yaml` entry.
- **Third-party software it needs** that can't be redistributed (a vendor's CLI, for
  example) is downloaded at image build, on the owner's machine, and listed in the
  manifest's `third_party`.

See core's `docs/plugins.md`, §15 (LLM providers) and §16 (running plugins on Compose).
