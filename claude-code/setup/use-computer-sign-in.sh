#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Use the Claude Code sign-in already on this computer (Linux), instead of signing in
# inside the plugin's container (PERS-07).
#
#   cd app-aftercare/deploy/compose          # the folder with docker-compose.yml
#   plugins/claude-code/setup/use-computer-sign-in.sh           # share it
#   plugins/claude-code/setup/use-computer-sign-in.sh --undo    # stop sharing
#
# What it does:
#   1. asks Claude Code on this computer whether it's signed in (`claude auth status`,
#      keeping only "loggedIn"; the rest, which includes your email, is thrown away);
#   2. asks you before sharing;
#   3. writes CLAUDE_SIGN_IN_FOLDER and CLAUDE_PLUGIN_SIGN_IN_FROM to .env, replacing
#      any earlier values and leaving every other line alone;
#   4. restarts the plugin's container, then asks Claude Code in it the same question.
#
# It never opens, copies or reads your sign-in. Claude Code does all of that itself.
#
# For tests: --yes skips the question; CLAUDE_SETUP_OS overrides `uname -s`;
# CLAUDE_SETUP_UID overrides `id -u`.

set -euo pipefail

ENV_FILE=".env"
UNDO=false
ASSUME_YES=false
for arg in "$@"; do
  case "$arg" in
    --undo) UNDO=true ;;
    --yes|-y) ASSUME_YES=true ;;
    -h|--help) sed -n '3,22p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg (try --help)" >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }

container_hint="Sign in inside App Aftercare's container instead: docker compose run --rm claude-sign-in (see 'Sign in inside the container' in the plugin README)."

if [ ! -f docker-compose.yml ]; then
  say "Run this from the folder that has App Aftercare's docker-compose.yml (app-aftercare/deploy/compose)."
  exit 1
fi

# Replace KEY=... in .env (or add it), keeping every other line as it was.
set_env() {
  local key="$1" value="$2" tmp
  touch "$ENV_FILE"
  tmp="$(mktemp "${ENV_FILE}.XXXXXX")"
  grep -v -E "^[[:space:]]*${key}=" "$ENV_FILE" > "$tmp" || true
  printf '%s=%s\n' "$key" "$value" >> "$tmp"
  cat "$tmp" > "$ENV_FILE" && rm -f "$tmp"
}

unset_env() {
  local key="$1" tmp
  [ -f "$ENV_FILE" ] || return 0
  tmp="$(mktemp "${ENV_FILE}.XXXXXX")"
  grep -v -E "^[[:space:]]*${key}=" "$ENV_FILE" > "$tmp" || true
  cat "$tmp" > "$ENV_FILE" && rm -f "$tmp"
}

# "true" if Claude Code's status answer says loggedIn: true. Nothing else is kept.
logged_in() {
  grep -q -E '"loggedIn"[[:space:]]*:[[:space:]]*true'
}

restart_plugin() {
  say "Restarting App Aftercare's Claude Code container…"
  docker compose up -d claude-code
}

if $UNDO; then
  unset_env CLAUDE_SIGN_IN_FOLDER
  unset_env CLAUDE_PLUGIN_SIGN_IN_FROM
  restart_plugin
  say "Done. App Aftercare no longer uses this computer's Claude Code sign-in. It's back on the container's own sign-in, if it has one: docker compose run --rm claude-sign-in"
  exit 0
fi

os="${CLAUDE_SETUP_OS:-$(uname -s)}"
if [ "$os" = "Darwin" ]; then
  say "On a Mac, Claude Code keeps its sign-in in the Keychain, which App Aftercare can't share. $container_hint"
  exit 1
fi

if ! grep -q "docker-compose.claude-code.yml" "$ENV_FILE" 2>/dev/null && \
   [[ "${COMPOSE_FILE:-}" != *docker-compose.claude-code.yml* ]]; then
  say "The Claude Code plugin isn't turned on yet. Add it to COMPOSE_FILE in .env first (plugin README, 'Add it to your install', step 2)."
  exit 1
fi

# The container runs Claude Code as uid 1000, and Claude Code keeps the sign-in
# readable by its owner only. So sharing works when that's you.
uid="${CLAUDE_SETUP_UID:-$(id -u)}"
if [ "$uid" != "1000" ]; then
  say "Your user ID is $uid, and App Aftercare's container can only share a sign-in that belongs to user ID 1000. $container_hint"
  exit 1
fi

if ! command -v claude >/dev/null 2>&1; then
  say "Claude Code isn't installed on this computer. Install it and sign in, then run this again. Or sign in inside App Aftercare's container: docker compose run --rm claude-sign-in"
  exit 1
fi

if ! claude auth status --json 2>/dev/null | logged_in; then
  say "Claude Code is installed but not signed in. Run claude, sign in, then run this again."
  exit 1
fi

folder="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
if [ ! -d "$folder" ]; then
  say "Claude Code says it's signed in, but its folder ($folder) isn't there. $container_hint"
  exit 1
fi
folder="$(cd "$folder" && pwd -P)"

say "App Aftercare can use the Claude Code sign-in on this computer, so you don't have to sign in again."
say "This shares your Claude Code folder ($folder) with App Aftercare's Claude Code container."
say "That folder also holds your Claude Code history and settings. App Aftercare never opens them, but anything that can read the container could."
if ! $ASSUME_YES; then
  printf 'Share it? [y/N] '
  read -r answer || answer=""
  case "$(printf '%s' "$answer" | tr '[:upper:]' '[:lower:]')" in
    y|yes) ;;
    *) say "Nothing changed."; exit 1 ;;
  esac
fi

set_env CLAUDE_SIGN_IN_FOLDER "$folder"
set_env CLAUDE_PLUGIN_SIGN_IN_FROM computer
restart_plugin

say "Checking…"
if docker compose exec -T -e HOME=/data/home claude-code claude auth status --json 2>/dev/null | logged_in; then
  say "Done. App Aftercare now uses the Claude Code sign-in on this computer. If you sign out of Claude Code here, App Aftercare stops using Claude too. To undo: run this again with --undo."
  say "Config Manager → 🤖 LLMs shows Claude in use within a minute."
else
  say "The folder is shared, but Claude Code in App Aftercare's container doesn't see a sign-in yet. Wait a few seconds and run: docker compose exec -e HOME=/data/home claude-code claude auth status"
  say "If it still says it isn't signed in, undo this (--undo) and $container_hint"
  exit 1
fi
