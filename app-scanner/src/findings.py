# SPDX-License-Identifier: Apache-2.0
"""Turning a scanner's findings into what core accepts (contract 1.4).

Each scanner's parser already builds Finding objects with only the contract's fields,
and never copies secret values, code snippets, request or response content. This is
the second line: every field is reduced to one line of plain text and capped, unknown
severities become info, references that aren't https are dropped, findings are sorted
worst first and cut to MAX_FINDINGS. The summary counts everything found, including
what was cut.
"""

import re

from scanner_api import SEVERITIES, Finding

MAX_FINDINGS = 500
CAPS = {"title": 200, "location": 500, "rule_id": 100, "fix": 1000, "reference_url": 500}
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SPACES = re.compile(r"\s+")
_TAGS = re.compile(r"<[^>]+>")


def plain(value, limit: int) -> str:
    """One line of plain text, at most `limit` characters."""
    text = _CONTROL.sub(" ", str(value or ""))
    return _SPACES.sub(" ", text).strip()[:limit]


def strip_html(value) -> str:
    return _TAGS.sub(" ", str(value or ""))


def first_https(value) -> str:
    match = re.search(r"https://[^\s<>\"')]+", str(value or ""))
    return match.group(0) if match else ""


def prepare(findings: list) -> tuple:
    """(summary, findings for core, truncated)."""
    rows = []
    for f in findings:
        if not isinstance(f, Finding):
            continue
        severity = f.severity if f.severity in SEVERITIES else "info"
        title = plain(f.title, CAPS["title"]) or "Untitled finding"
        reference = plain(f.reference_url, CAPS["reference_url"]) if f.reference_url else ""
        rows.append({
            "severity": severity, "title": title,
            "location": plain(f.location, CAPS["location"]),
            "rule_id": plain(f.rule_id, CAPS["rule_id"]),
            "fix": plain(f.fix, CAPS["fix"]),
            "reference_url": reference if reference.startswith("https://") else None,
        })
    summary = {s: 0 for s in SEVERITIES}
    for row in rows:
        summary[row["severity"]] += 1
    rows.sort(key=lambda r: (SEVERITIES.index(r["severity"]), r["title"].lower()))
    return summary, rows[:MAX_FINDINGS], len(rows) > MAX_FINDINGS
