# SPDX-License-Identifier: Apache-2.0
"""Runs the Claude Code CLI once per generation, as a text writer and nothing more.

    claude -p --output-format json --tools "" --strict-mcp-config --no-session-persistence
           --disable-slash-commands --safe-mode --setting-sources project
           --permission-mode dontAsk --model <model> --system-prompt <system>
    (prompt on stdin)

Checked against Claude Code 2.1.220's `claude --help` (pinned in the Dockerfile).
Re-check when bumping the pin: headless flags have changed between releases.

Why each choice:

- **No tools** (`--tools ""`), **no MCP servers** (`--strict-mcp-config` with no
  `--mcp-config`), **no slash commands**. The prompt carries the user's survey answers,
  which are untrusted text. With no tools, nothing in a prompt can make the CLI read a
  file, run a command, or call back into App Aftercare. It can only answer.
- **No customisations or settings.**
  - In the container, the CLI has a HOME of its own (CLAUDE_PLUGIN_DATA_DIR/home) and an
    empty temporary working directory, so there's nothing to pick up anyway.
  - The flags make sure of it everywhere: `--safe-mode` (no CLAUDE.md, skills, plugins,
    hooks, MCP, agents or output styles; sign-in still works), `--setting-sources
    project` (only the empty working directory's settings, so none of the user's), and
    `--permission-mode dontAsk` (overrides a `defaultMode` such as `plan`).
  - This was found the hard way: run on a developer's desktop, a user-level
    `defaultMode: plan` and CLAUDE.md leaked into a generated draft.
  - `--bare` isn't used: it disables subscription sign-in and accepts only an API key.
- **No session kept** (`--no-session-persistence`): every call stands alone, and no
  transcript holding someone's survey sits on disk afterwards.
- **The prompt goes on stdin**, never on the command line, where `ps` would show it and
  length limits apply.
- **The CLI signs itself in.** The owner ran `claude auth login` (the `claude-sign-in`
  service), and Claude Code keeps that sign-in in its own home folder
  (CLAUDE_PLUGIN_DATA_DIR/home). This module points HOME there and nothing more: it
  never reads, copies or passes a credential. Anthropic's terms allow a subscription to
  be used through the unmodified binary the owner signed in to themselves; a product
  collecting or forwarding the token is what they don't allow.
- **A clean environment**: PATH, that HOME, and switches that stop the CLI updating
  itself or reporting home. Nothing else, and in particular no ANTHROPIC_API_KEY, so
  the CLI can't silently fall back to pay-per-token billing.
- **A deadline that kills the whole process group** and a semaphore (default 1 at a
  time), because App Aftercare drafts ideas one after another and a stuck CLI must not pile up.
- **Nothing is logged** except outcome and elapsed time. Never the prompt, the answer,
  or the CLI's own output.
"""

import asyncio
import json
import os
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from typing import Optional

import settings
import store

FLAGS = ["-p", "--output-format", "json", "--tools", "", "--strict-mcp-config",
         "--no-session-persistence", "--disable-slash-commands", "--safe-mode",
         "--setting-sources", "project", "--permission-mode", "dontAsk"]

# Words the CLI uses when it isn't signed in, or the token was refused.
_NOT_SIGNED_IN = ("not logged in", "/login", "invalid api key", "oauth", "authentication",
                  "unauthorized", "401", "token has expired", "token expired")
_USAGE_LIMIT = ("usage limit", "limit reached", "rate limit", "out of credits", "quota")

_semaphore: Optional[asyncio.Semaphore] = None


@dataclass(frozen=True)
class Outcome:
    text: Optional[str] = None
    code: Optional[str] = None      # not_ready | usage_limit | timeout | failed
    message: str = ""


def _get_semaphore() -> asyncio.Semaphore:
    global _semaphore
    if _semaphore is None:
        _semaphore = asyncio.Semaphore(settings.concurrency())
    return _semaphore


def environment() -> dict:
    """The CLI's whole environment. Built from scratch, never inherited wholesale."""
    if settings.use_existing_login():
        # Development on a desktop: the CLI's own sign-in on this machine. Keep what the
        # OS needs, drop anything that would change which account or endpoint is used.
        # Every CLAUDE* name goes: a parent Claude Code session sets several, and they'd
        # tie this run to it.
        env = {k: v for k, v in os.environ.items()
               if not k.upper().startswith(("ANTHROPIC_", "CLAUDE", "AI_AGENT"))}
    else:
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
               "HOME": str(store.cli_home()), "LANG": "C.UTF-8"}
    env.update({"DISABLE_AUTOUPDATER": "1", "DISABLE_TELEMETRY": "1",
                "DISABLE_ERROR_REPORTING": "1"})
    return env


def command(cli: str, model: str, system: str) -> list:
    return [cli, *FLAGS, "--model", model, "--system-prompt", system]


def classify(text: str) -> str:
    lowered = (text or "").lower()
    if any(word in lowered for word in _USAGE_LIMIT):
        return "usage_limit"
    if any(word in lowered for word in _NOT_SIGNED_IN):
        return "not_ready"
    return "failed"


def _kill(proc: subprocess.Popen) -> None:
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, OSError):
        pass


def _run_blocking(argv: list, env: dict, prompt: str, timeout: float) -> tuple:
    """(returncode, stdout, stderr), or None on timeout. Runs in a worker thread."""
    with tempfile.TemporaryDirectory(prefix="claude-run-") as cwd:
        proc = subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=(os.name == "posix"),
        )
        try:
            out, err = proc.communicate(prompt.encode("utf-8"), timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill(proc)
            proc.communicate()
            return None
        return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def parse(returncode: int, stdout: str, stderr: str) -> Outcome:
    """Turn the CLI's JSON result into an outcome. Its raw text never leaves this function."""
    try:
        result = json.loads(stdout.strip().splitlines()[-1]) if stdout.strip() else None
    except (ValueError, IndexError):
        result = None
    if isinstance(result, dict):
        text = result.get("result")
        if not result.get("is_error") and returncode == 0 and isinstance(text, str) and text.strip():
            return Outcome(text=text)
        return Outcome(code=classify(f"{text} {result.get('subtype', '')} {stderr}"))
    return Outcome(code=classify(stderr))


async def generate(model: str, system: str, prompt: str) -> Outcome:
    cli = settings.cli_path()
    if not cli:
        return Outcome(code="not_ready", message="Claude Code isn't installed in the plugin's container.")
    # No sign-in check here: if Claude Code isn't signed in, the CLI says so, and that's
    # mapped to not_ready below. This module never looks at the sign-in itself.
    timeout = settings.timeout_seconds()
    started = time.monotonic()
    async with _get_semaphore():
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 1:
            return Outcome(code="timeout")
        ran = await asyncio.to_thread(_run_blocking, command(cli, model, system),
                                      environment(), prompt, remaining)
    elapsed = int((time.monotonic() - started) * 1000)
    if ran is None:
        print(f"[claude-code] generate outcome=timeout elapsed_ms={elapsed}")
        return Outcome(code="timeout")
    outcome = parse(*ran)
    print(f"[claude-code] generate outcome={outcome.code or 'ok'} elapsed_ms={elapsed}")
    if outcome.code == "not_ready":
        _forget_login()
        return Outcome(code="not_ready",
                       message=f"Claude Code isn't signed in, or its sign-in has expired. {settings.sign_in_hint()}")
    if outcome.code == "usage_limit":
        return Outcome(code="usage_limit",
                       message="Your Claude subscription's usage limit has been reached. Try again later, "
                               "or choose another LLM in Config Manager.")
    return outcome


LOGIN_CACHE_SECONDS = 15
_login_cache: dict = {}


def _forget_login() -> None:
    _login_cache.clear()


def logged_in() -> bool:
    """Whether Claude Code says it's signed in: `claude auth status --json` -> loggedIn.

    Asked of the CLI, never worked out from its files. Cached for LOGIN_CACHE_SECONDS,
    because core asks for status on behalf of every pipeline step (it caches 30 s per
    user too). Only the loggedIn flag is kept; the rest of the CLI's answer (it includes
    the account's email) is discarded unread.
    """
    now = time.monotonic()
    cached = _login_cache.get("value")
    if cached and cached[0] > now:
        return cached[1]
    cli = settings.cli_path()
    result = False
    if cli:
        try:
            done = subprocess.run([cli, "auth", "status", "--json"], env=environment(),
                                  capture_output=True, timeout=10)
            result = json.loads(done.stdout.decode("utf-8", "replace")).get("loggedIn") is True
        except (OSError, ValueError, AttributeError, subprocess.TimeoutExpired):
            result = False
    _login_cache["value"] = (now + LOGIN_CACHE_SECONDS, result)
    return result
