# Vendored plugin contract

This directory is a verbatim copy of `plugin-contract/` from the Locol Content AI core
repository (Apache-2.0, see `LICENSE` and `NOTICE` here). It was taken on 2026-11-23
from the working tree of branch `release-v0.2.0` (on top of commit `17affcb`), with the
contract 1.4.0 additions (app scanners, CORE-57/58) and 1.5.0 additions (scan progress
and output, CORE-62) not yet committed there. Contract version: see `VERSION`.

The framework declares `^1.4`: it runs against a 1.4 core, which ignores the 1.5 fields
it sends (step, progress, output), and a 1.5 core shows them.

Re-vendor from the commit (or tag) that ships 1.5.0 and record it here. To update: copy
`plugin-contract/` from the core checkout over this directory, keep this file, and run
the tests. The fixtures in `fixtures/` are what the tests replay.

The plugin code doesn't import from here at runtime. `src/verify.py` is its own copy of
`verify.py`, and a test checks the two stay identical.
