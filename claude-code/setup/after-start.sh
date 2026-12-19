#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Run by App Aftercare's installer once everything is up (PERS-09, PERS-10), from core's
# compose folder. Makes sure Claude Code in App Aftercare's container is signed in:
#
#   1. already signed in?  Say so and stop. This is why re-running the installer, or
#      rebuilding the image, never asks you to sign in again: the sign-in lives in
#      data/claude-code/ (or your computer's Claude Code folder), not in the image.
#   2. Linux, with Claude Code signed in on this computer?  Offer to share that sign-in
#      (setup/use-computer-sign-in.sh, which asks first).
#   3. otherwise: sign in inside the container, once (docker compose run --rm claude-sign-in).
#
# Exit 0 when signed in, 1 when not (the installer then lists the plugin as "needs
# attention"). With AFTERCARE_INSTALL_NONINTERACTIVE=1 it never prompts.
#
# Like setup/use-computer-sign-in, it never opens, copies or reads a sign-in. It asks
# Claude Code, and keeps only "loggedIn".

set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
NONINTERACTIVE="${AFTERCARE_INSTALL_NONINTERACTIVE:-0}"
REASON="${AFTERCARE_INSTALL_REASON:-install}"
OS="${CLAUDE_SETUP_OS:-$(uname -s)}"

logged_in() { grep -Eq '"loggedIn"[[:space:]]*:[[:space:]]*true'; }

# The container may have only just started, so ask a few times.
container_signed_in() {
  local try
  for try in 1 2 3; do
    if docker compose exec -T -e HOME=/data/home claude-code claude auth status --json 2>/dev/null | logged_in; then
      return 0
    fi
    [ "$try" = 3 ] || sleep "${CLAUDE_SETUP_RETRY_SECONDS:-2}"   # tests set 0
  done
  return 1
}

# Was this install ever signed in? A refresh alone isn't enough to say so (PERS-18): the
# installer calls any second run a refresh, including one after a first run that failed
# before anyone signed in. So this script leaves an empty marker, signed-in-before, in the
# plugin's data folder whenever it finds Claude Code signed in, and looks for that. It
# says nothing about the sign-in itself, which this script never touches.
mark_signed_in() { docker compose exec -T claude-code touch /data/signed-in-before >/dev/null 2>&1 || true; }
had_sign_in() { docker compose exec -T claude-code test -e /data/signed-in-before >/dev/null 2>&1; }

if container_signed_in; then
  mark_signed_in
  echo "Claude Code is signed in. Nothing to do."
  exit 0
fi

if [ "$REASON" = refresh ] && had_sign_in; then
  echo "Claude Code was set up here before but isn't signed in now. If the plugin's Claude Code"
  echo "version changed, a sign-in made by a newer version may not be readable by an older one."
  echo "Otherwise the session may have ended (signed out, or ended in your Claude account)."
fi

if [ "$NONINTERACTIVE" = 1 ]; then
  echo "Claude Code isn't signed in yet. When you're ready, run, from this folder:"
  echo "  docker compose run --rm claude-sign-in"
  echo "App Aftercare uses App Aftercare Default until then."
  exit 1
fi

# 2. This computer's sign-in (Linux only here; Windows runs after-start.ps1, and a Mac
#    keeps its sign-in in the Keychain, which a container can't reach).
case "$OS" in
  Linux*)
    if command -v claude >/dev/null 2>&1 && claude auth status --json 2>/dev/null | logged_in; then
      echo ""
      echo "Claude Code is signed in on this computer, and App Aftercare can use that sign-in."
      if bash "$HERE/use-computer-sign-in.sh"; then
        mark_signed_in
        exit 0
      fi
      echo ""
      echo "Then let's sign in inside App Aftercare's container instead."
    fi
    ;;
esac

# 3. Sign in inside the container (PERS-08).
cat <<'STEPS'

Sign in to Claude, once. Claude Code keeps the sign-in in data/claude-code/, so
rebuilding or re-installing won't ask again.

  1. Open the link Claude Code prints (Ctrl+click or Cmd+click it, or copy it into
     your browser).
  2. Sign in to Claude and click Authorize.
  3. Copy the code on the next page (its Copy Code button).
  4. Paste it here ONCE and press Enter. It may not show on screen; that's normal.
  5. Wait for "Login successful."

STEPS
if [ -n "${MSYSTEM:-}" ] && command -v winpty >/dev/null 2>&1; then
  # Git Bash can't pass a paste to Docker without winpty (README, "Sign in").
  winpty docker compose run --rm claude-sign-in
else
  docker compose run --rm claude-sign-in
fi

if container_signed_in; then
  mark_signed_in
  echo "Claude Code is signed in. App Aftercare uses it within a minute."
  exit 0
fi
echo "Claude Code isn't signed in yet. Run docker compose run --rm claude-sign-in when you're ready."
echo "App Aftercare uses App Aftercare Default until then."
exit 1
