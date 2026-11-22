# Vendored plugin contract

This directory is a verbatim copy of `plugin-contract/` from the Locol Content AI core
repository (Apache-2.0, see `LICENSE` and `NOTICE` here). It was taken from the
working tree of branch `release-v0.2.0` (on top of commit `aaef5c1`), with the
contract 1.3.0 additions not yet committed there. Contract version: see `VERSION`.

Re-vendor from the commit (or tag) that ships 1.3.0 and record it here. To update:
copy `plugin-contract/` from the core checkout over this directory, keep this file,
and run the tests. The fixtures in `fixtures/` are what the tests replay.

The plugin code doesn't import from here at runtime. `src/verify.py` is its own copy
of `verify.py`, and a test checks the two stay identical.
