# app-scanner-zap: ZAP for My Apps

A scanner plugin for the [app-scanner framework](../app-scanner/) (PERS-05). Apache-2.0.
[ZAP](https://www.zaproxy.org) is Apache-2.0; its image (`ghcr.io/zaproxy/zaproxy`) is
pulled at scan time and not redistributed.

**Explores your running web app and reports weaknesses in how it responds:** missing
security headers, unsafe cookies, information leaks, mixed content, and (only when you
allow it) injection problems. Needs a local or public address.

| Option | Default |
|---|---|
| Which address? (when both) | Public |
| How deep? | Baseline: look, don't touch (`zap-baseline.py`) |
| Use a real browser to explore? | As the app survey says: yes for single-page apps (`-j`) |
| How long should it explore? | 2 minutes |
| Which problems should it show? | Medium and up |
| When | Run now only. Weekly if you choose |

- **Modes:** Baseline (passive); API (`zap-api-scan.py` against your OpenAPI file);
  Full (`zap-full-scan.py`, **attacks**: only for a local app or a public one you said
  you own; otherwise it runs the baseline and says so). Try a full scan against a local
  or staging copy, not production data.
- **Memory:** 2 GB for the scan container.
- **Findings:** one per alert type, with the first page and "and N more pages", the
  solution as plain text and an https reference. Evidence, other info, parameters and
  request or response content are never copied (a test checks).
- **Not yet:** logged-in scans. ZAP only checks the pages it can reach without logging in.
- **Add-on updates:** the pinned image is what runs. Check whether your ZAP version's
  scripts update add-ons on start, and turn that off with a `-z "-config …"` option if
  so, when you pin a new version.
