# SPDX-License-Identifier: Apache-2.0
"""A scan's console output, made fit to show the owner (PERS-06).

Core shows the output under "Technical details", and quotes its end to the owner's own
AI model when it explains a run (contract 1.5, CORE-62/63). The contract says a plugin
must mask secrets before sending output, and this is where that happens, because only
here is it known what each scanner prints:

1. each line goes through the scanner's own output_filter(line), if it has one, which
   may drop it (Nuclei's result lines can carry extracted values: they're in the report
   file, not the console);
2. then mask() hides the common key shapes;
3. sections are joined with a divider per step ("── Downloading checks ──"), so a
   failed download shows its own reason above the scan's.

Core masks again as a backstop and keeps the last 64 KB, as this does.
"""

import re
from typing import Callable, List, Optional, Tuple

LIMIT = 64 * 1024
HIDDEN = "‹hidden›"

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")

# High-confidence shapes only: anything matched is replaced, so a loose pattern would hide
# ordinary output the owner needs. (name, pattern); a `keep` group survives.
MASKS: List[Tuple[str, "re.Pattern"]] = [(name, re.compile(pattern)) for name, pattern in (
    ("aws-access-key-id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("aws-secret-access-key", r"(?i)(?P<keep>aws_secret_access_key\s*[:=]\s*)[\"']?[A-Za-z0-9/+=]{40}"),
    ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    ("openai-style-key", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}"),
    ("github-token", r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"),
    ("slack-token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("stripe-key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("private-key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    ("bearer-token", r"(?i)(?P<keep>\bauthorization:\s*bearer\s+)[A-Za-z0-9._\-~+/]{8,}=*"),
    ("assigned-secret", r"(?i)(?P<keep>\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\b"
                        r"\s*[:=]\s*)[\"']?[^\s\"'<>]{4,}"),
)]


def _hide(match: "re.Match") -> str:
    keep = match.groupdict().get("keep")
    return f"{keep}{HIDDEN}" if keep else HIDDEN


def mask(text: str) -> str:
    for _name, pattern in MASKS:
        text = pattern.sub(_hide, text)
    return text


def clean(raw: str, line_filter: Optional[Callable[[str], Optional[str]]] = None) -> str:
    """One container's output: escapes gone, the scanner's filter applied, secrets masked."""
    text = _ANSI.sub("", (raw or "").replace("\r\n", "\n").replace("\r", "\n"))
    if line_filter is not None:
        kept = []
        for line in text.split("\n"):
            try:
                shown = line_filter(line)
            except Exception:  # a filter bug must not leak the line: drop it
                shown = None
            if shown is not None:
                kept.append(shown)
        text = "\n".join(kept)
    return mask(text)


def tail(text: str, limit: int = LIMIT) -> str:
    data = text.encode("utf-8")
    if len(data) <= limit:
        return text
    cut = data[-limit:].decode("utf-8", "ignore")
    newline = cut.find("\n")
    return cut[newline + 1:] if 0 <= newline < 2048 else cut


class Sections:
    """The run's output so far: one section per container run, under a divider."""

    def __init__(self):
        self._done: List[str] = []
        self._current_title = ""
        self._current = ""

    def start(self, title: str) -> None:
        self._finish()
        self._current_title, self._current = title, ""

    def update(self, cleaned: str) -> None:
        self._current = cleaned

    def _finish(self) -> None:
        if self._current_title or self._current:
            self._done.append(self._render(self._current_title, self._current))
        self._current_title, self._current = "", ""

    @staticmethod
    def _render(title: str, body: str) -> str:
        head = f"── {title} ──" if title else ""
        return "\n".join(x for x in (head, body.rstrip("\n")) if x)

    def text(self) -> str:
        parts = list(self._done)
        if self._current_title or self._current:
            parts.append(self._render(self._current_title, self._current))
        return tail("\n\n".join(parts))
