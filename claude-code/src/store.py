# SPDX-License-Identifier: Apache-2.0
"""Who this plugin writes for. That's the only state it keeps itself.

    CLAUDE_PLUGIN_DATA_DIR/
      owner-user-id   the one App Aftercare account this plugin serves, pinned on first use
      home/           Claude Code's own home folder. The CLI keeps its sign-in here,
                      written by `claude auth login`. This plugin never opens,
                      reads or copies anything in it.

**No credential passes through this plugin.** The owner signs in to the unmodified
Claude Code binary themselves, and the CLI stores and uses its own sign-in. Either
inside the container (`docker compose run --rm claude-sign-in` runs `claude auth
login`), or on their own computer, whose Claude Code folder the Compose override then
mounts at home/.claude (PERS-07). Both ways, this plugin never opens that folder. This is the path
Anthropic's terms allow for subscriptions: products must not collect, store or
intermediate Claude.ai credentials or tokens.

**One subscription, one App Aftercare account.** A Claude subscription belongs to one person,
and must not be used on behalf of other users. So:

- with CLAUDE_PLUGIN_OWNER_USERNAME set, only that username is accepted. A value that
  isn't one username (a comma or a space in it) is refused, and *nobody* is accepted:
  this fails closed rather than shares;
- otherwise the first account core asks about is pinned as the owner ("trust on first
  use"). On a personal install that's the owner, who registers and logs in first.
  Delete owner-user-id to choose again.
"""

import os
import tempfile
import threading
from pathlib import Path

import settings

OWNER_FILE = "owner-user-id"

_lock = threading.Lock()
_warned = False


def write_atomic(name: str, text: str) -> None:
    directory = settings.data_dir()
    directory.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=directory, prefix=f".{name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(temp, 0o600)
        os.replace(temp, directory / name)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def _read(name: str) -> str:
    try:
        return (settings.data_dir() / name).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def accepts(user_id: str, username: str) -> bool:
    """Whether to write for this App Aftercare account (see the module doc)."""
    global _warned
    configured = settings.owner_username()
    if configured is not None:
        if not settings.is_single_username(configured):
            if not _warned:
                print("[claude-code] CLAUDE_PLUGIN_OWNER_USERNAME must be exactly one username; "
                      "accepting nobody until it is")
                _warned = True
            return False
        return username == configured
    with _lock:
        owner = _read(OWNER_FILE)
        if not owner:
            write_atomic(OWNER_FILE, user_id + "\n")
            print("[claude-code] no owner configured: pinned the first account that asked")
            return True
        return owner == user_id


def cli_home() -> Path:
    """Claude Code's own home folder. Created if missing; its contents are the CLI's."""
    home = settings.data_dir() / "home"
    home.mkdir(parents=True, exist_ok=True)
    return home
