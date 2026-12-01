# app-scanner-nuclei: Nuclei for My Apps

A scanner plugin for the [app-scanner framework](../app-scanner/) (PERS-04). Apache-2.0.
[Nuclei](https://github.com/projectdiscovery/nuclei) and its templates are MIT; its image
(`projectdiscovery/nuclei`) is pulled at scan time and not redistributed.

**Checks your running app from the outside** for known exposures: exposed `.env` or
`.git`, open admin or debug pages, default logins, known CVEs. Needs a local or public
address. Only scan apps you own or may test.

| Option | Default |
|---|---|
| Which address? (when both) | Public |
| Which problems should it show? | Medium and up |
| Detect my tech stack first? | Yes (`-as`) |
| How hard can it push? | Gently, 50 requests a second |
| Include intrusive checks? | No. Yes only takes effect for a local app or a public one you said you own |
| When | Run now, then weekly (Wednesday 09:00) |

- **No out-of-band calls:** `-no-interactsh` is always set. Interactsh would send
  callbacks through ProjectDiscovery's public servers, telling a third party what was
  scanned and what was found. The cost: blind SSRF/RCE-style checks can't confirm.
- **Always excluded:** `dos` and `fuzz` templates.
- **Templates** live in the volume `aftercare-app-scanner-cache-nuclei`. They're updated
  before a scan when older than a day; if that fails, the scan uses the ones it has and
  says from when.
- **Findings** keep the template's name, the matched URL, the remediation and an https
  reference. Request and response bodies, extracted results and curl commands are
  never copied (a test checks).
- **What you see (PERS-06):** a stats line every 10 s (`-stats -si 10`) gives the
  progress bar in My Apps, and Nuclei's own log lines appear under Technical details.
  Its result lines are dropped from that output, because extracted values can hold
  tokens: the findings come from the report file.
- **A template update is checked, not trusted.** It must leave at least 100 files in
  `templates/`, or it counts as failed and is tried again on the next scan. On
  2026-11-23 an update run with `-disable-update-check` exited 0 without downloading
  anything, and every scan for a day then failed with "no templates". The update step
  no longer passes that flag (the scan still does).
- **Image:** `projectdiscovery/nuclei:v3.3.8`. `v3.3.7`, the tag first pinned here, was
  never published.
