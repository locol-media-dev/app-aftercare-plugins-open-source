# Vendored plugin contract

This directory is a verbatim copy of `plugin-contract/` from the App Aftercare core
repository (Apache-2.0, see `LICENSE` and `NOTICE` here). It was taken on 2026-12-01
from the working tree of branch `release-v0.2.0` (on top of commit `bff6e43`), with the
contract 2.0.0 rename (CORE-65: `X-Aftercare-*` headers, new test-only signing secret,
regenerated fixtures) not yet committed there. Contract version: see `VERSION`.

The framework declares `^2.0`. It needs a 2.0 core, which reads the `X-Aftercare-*`
headers and shows the scan progress fields it sends (step, progress, output).

Re-vendor from the commit (or tag) that ships 2.0.0 and record it here. To update: copy
`plugin-contract/` from the core checkout over this directory, keep this file, and run
the tests. The fixtures in `fixtures/` are what the tests replay.

The plugin code doesn't import from here at runtime. `src/verify.py` is its own copy of
`verify.py`, and a test checks the two stay identical.

Re-vendored on 2026-12-01 from core commit `8bd8ea3` (branch `release-v0.2.0`), which added `install/` (the install manifest, CORE-67) and its CHANGELOG and README entries. Contract version unchanged (2.0.0).

Re-vendored on 2026-12-05 from the working tree of core branch `release-v0.2.0` (not yet committed there): contract **2.1.0**, which adds the `scanner.folders` call (CORE-70, 📁 Browse… in the App survey), its answer schema and fixtures. The framework still declares `^2.0`: a 2.0 core never sends the call, and everything else is unchanged.
