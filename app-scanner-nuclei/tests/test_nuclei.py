# SPDX-License-Identifier: Apache-2.0
"""Nuclei's adapter: the command, the template update, what it keeps. No Docker."""

import json
import shutil
import time
from pathlib import Path

import pytest

from scanner_api import Context, ScanError, load_scanner

FOLDER = Path(__file__).resolve().parents[1]


@pytest.fixture
def nuclei():
    return load_scanner(FOLDER)


def ctx(**kw):
    defaults = {"run_id": "r", "options": {}, "url": "http://host.docker.internal:3000", "cache_path": "/cache"}
    return Context(**{**defaults, **kw})


def test_interactsh_is_always_off_and_dos_fuzz_always_excluded(nuclei):
    args = nuclei.build_run(ctx(options={"intrusive": "Yes"}, active_allowed=True)).args
    assert "-no-interactsh" in args
    assert args[args.index("-exclude-tags") + 1] == "dos,fuzz"
    args = nuclei.build_run(ctx(options={"intrusive": "Yes"}, active_allowed=False)).args
    assert args[args.index("-exclude-tags") + 1] == "dos,fuzz,intrusive"


def test_defaults(nuclei):
    args = nuclei.build_run(ctx(options={"show": "Medium and up", "detect_stack": "Yes",
                                         "pace": "Gently (50 requests a second)"})).args
    assert args[args.index("-severity") + 1] == "medium,high,critical"
    assert args[args.index("-rate-limit") + 1] == "50" and "-as" in args


def test_templates_update_when_older_than_a_day(nuclei):
    assert nuclei.prepare(ctx(prepared_at=None))[0].args[0] == "-update-templates"
    assert nuclei.prepare(ctx(prepared_at=time.time())) == []


def test_no_templates_at_all_fails(nuclei):
    with pytest.raises(ScanError, match="couldn't download its checks"):
        nuclei.build_run(ctx(prepare_failed=True, prepared_at=None))


def test_parse_keeps_no_response_content(nuclei, tmp_path):
    shutil.copy(FOLDER / "tests" / "reports" / "report.jsonl", tmp_path / "report.jsonl")
    parsed = nuclei.parse(tmp_path, ctx(prepare_failed=True, prepared_at=time.time() - 3 * 86400))
    text = json.dumps([f.__dict__ for f in parsed.findings])
    assert "sk_live_DO_NOT_LEAK" not in text and "curl" not in text
    assert [f.rule_id for f in parsed.findings] == ["exposed-env-file", "git-config"]
    assert parsed.findings[0].reference_url == "https://owasp.org/www-project-top-ten/"
    assert parsed.findings[1].reference_url is None
    assert parsed.findings[1].fix == "See the reference for how to fix this."
    assert parsed.message.startswith("Using checks from")
