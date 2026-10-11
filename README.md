# Locol Content AI: personal-edition plugins

This repository is for plugins used with the **personal (self-hosted, Docker Compose)**
edition of Locol Content AI. **It is empty on purpose.**

Decision (2026-10-10): only the hosted (cloud) deployment uses plugins for now. The
personal edition ships with `LOCOL_PLUGINS_ENABLED` unset and behaves exactly as if the
plugin architecture didn't exist. A personal install has one owner on their own
machine, and none of the first plugin use cases (password policy for strangers, email
verification, a waitlist) apply to it.

When that changes:
- Plugins here must work with `docker compose up` and no extra infrastructure: data in
  `./data`, Bifrost off, one user, localhost or LAN URLs.
- They build against the published plugin contract (`plugin-contract/` in the core
  repository, Apache-2.0), never against core's source.
- Core's Compose deployment would first need a story to support plugins at all: it has
  no namespace, so every plugin URL needs https or `LOCOL_PLUGINS_ALLOW_HTTP_HOSTS`,
  and loopback is always refused.

See the core repository's `docs/plugins.md` for the architecture.
