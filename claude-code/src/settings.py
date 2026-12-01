# SPDX-License-Identifier: Apache-2.0
"""Configuration, read from the environment on every call so tests can change it.

    CLAUDE_PLUGIN_SIGNING_SECRET_FILE  the secret core signs calls with (required)
    CLAUDE_PLUGIN_DATA_DIR             the owner pin, and Claude Code's own home (default /data)
    CLAUDE_PLUGIN_OWNER_USERNAME       the one App Aftercare username this plugin serves
                                       (default: the first account that asks)
    CLAUDE_PLUGIN_MODELS               id=label pairs, first is the default
                                       (default "haiku=Claude Haiku (fast),sonnet=Claude Sonnet")
    CLAUDE_PLUGIN_TIMEOUT_SECONDS      one generation's deadline            (default 160)
    CLAUDE_PLUGIN_CONCURRENCY          CLI runs at once                     (default 1)
    CLAUDE_PLUGIN_CLI                  the claude executable                (default: found on PATH)
    CLAUDE_PLUGIN_USE_EXISTING_LOGIN   true: use this machine's own Claude Code sign-in
                                       and home folder instead of the plugin's own.
                                       For running the plugin on a desktop during
                                       development, never in a container. (default false)
    CLAUDE_PLUGIN_SIGN_IN_FROM         where the owner signs in (default "container"):
                                       "computer" when the Compose override shares the
                                       computer's own Claude Code folder (PERS-07, set by
                                       setup/use-computer-sign-in), "container" when they
                                       sign in inside it (claude-sign-in). It only changes
                                       what the not-signed-in message tells them to do.
    CLAUDE_PLUGIN_SIGN_IN_HINT         what to tell the owner when not signed in, in
                                       "container" mode

The timeout must stay below the llm_provider.timeout_seconds core was given in
plugins.yaml (170 by default), so this plugin gives up first and can say why.
"""

import os
import shutil
from pathlib import Path

DEFAULT_MODELS = "haiku=Claude Haiku (fast),sonnet=Claude Sonnet"
DEFAULT_SIGN_IN_HINT = ("Run: docker compose run --rm claude-sign-in (the plugin README's "
                        "'Sign in inside the container' section shows each step).")
COMPUTER_NOT_SIGNED_IN = ("Claude Code on this computer isn't signed in. Open a terminal, "
                          "run claude and sign in. App Aftercare notices within a minute.")


def _int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        return default
    return value if low <= value <= high else default


def flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def signing_secret() -> bytes:
    with open(os.environ["CLAUDE_PLUGIN_SIGNING_SECRET_FILE"], "rb") as f:
        return f.read().strip()


def data_dir() -> Path:
    return Path(os.environ.get("CLAUDE_PLUGIN_DATA_DIR", "/data"))


def models() -> list:
    """[(id, label)] from CLAUDE_PLUGIN_MODELS. Bad entries are skipped."""
    pairs = []
    for part in os.environ.get("CLAUDE_PLUGIN_MODELS", DEFAULT_MODELS).split(","):
        model_id, _, label = part.strip().partition("=")
        model_id = model_id.strip()
        if model_id and all(c.isalnum() or c in "._:-" for c in model_id) and len(model_id) <= 64:
            pairs.append((model_id, (label.strip() or model_id)[:60]))
    return pairs


def timeout_seconds() -> int:
    return _int("CLAUDE_PLUGIN_TIMEOUT_SECONDS", 160, 5, 600)


def concurrency() -> int:
    return _int("CLAUDE_PLUGIN_CONCURRENCY", 1, 1, 4)


def cli_path():
    """The claude executable, or None if it isn't installed."""
    configured = os.environ.get("CLAUDE_PLUGIN_CLI", "").strip()
    return shutil.which(configured or "claude")


def use_existing_login() -> bool:
    return flag("CLAUDE_PLUGIN_USE_EXISTING_LOGIN")


def sign_in_from() -> str:
    """"computer" or "container". Anything else is "container", today's behaviour."""
    value = os.environ.get("CLAUDE_PLUGIN_SIGN_IN_FROM", "").strip().lower()
    return "computer" if value == "computer" else "container"


def sign_in_hint() -> str:
    return os.environ.get("CLAUDE_PLUGIN_SIGN_IN_HINT", DEFAULT_SIGN_IN_HINT).strip() or DEFAULT_SIGN_IN_HINT


def owner_username():
    """CLAUDE_PLUGIN_OWNER_USERNAME as given (stripped), or None when it isn't set."""
    raw = os.environ.get("CLAUDE_PLUGIN_OWNER_USERNAME")
    if raw is None or not raw.strip():
        return None
    return raw.strip()


def is_single_username(value: str) -> bool:
    """One username, not a list: a subscription must never serve several accounts."""
    return bool(value) and not any(c.isspace() or c in ",;" for c in value)
