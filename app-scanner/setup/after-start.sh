#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Run by App Aftercare's installer once everything is up (PERS-19), from core's compose
# folder. Says so when no folder on this computer is shared with the scanner: the
# installer's "accept every default" run shares none, and then every check on an app's
# folder stops with "couldn't finish". Websites and public git URLs still work.
#
# Exit 0 when a folder is shared (or it can't tell: it never blocks an install on a
# guess), 1 when none is (the installer then lists the plugin as "needs attention").
# It asks the running scanner which folders it was given, so what it reports is what the
# scanner sees, whatever set them (.env or the shell).

set -u

asked=0
for slot in 1 2 3; do
  if value="$(docker compose exec -T app-scanner printenv "APP_SCANNER_ROOT_$slot" 2>/dev/null)"; then
    asked=1
    if [ -n "$(printf '%s' "$value" | tr -d '[:space:]')" ]; then
      echo "Folders shared with the scanner: set (APP_SCANNER_ROOT_$slot and any others in .env)."
      exit 0
    fi
  fi
done

if [ "$asked" = 0 ]; then
  echo "Couldn't ask the scanner which folders it can read. My Apps says so if a check can't."
  exit 0
fi

echo "No folder on this computer is shared with the scanner yet, so My Apps can check"
echo "websites and public git URLs, but not code in a folder here. To share one, run:"
echo "  bash install.sh --reconfigure"
echo "and give the folder your code is in (or set APP_SCANNER_ROOT_1 in .env and run"
echo "bash install.sh again)."
exit 1
