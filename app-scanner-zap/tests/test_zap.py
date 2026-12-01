# SPDX-License-Identifier: Apache-2.0
"""ZAP's adapter: modes, the browser default, what it keeps. No Docker."""

import json
import shutil
from pathlib import Path

import pytest

from scanner_api import Context, ScanError, load_scanner

FOLDER = Path(__file__).resolve().parents[1]


@pytest.fixture
def zap():
    return load_scanner(FOLDER)


def ctx(**kw):
    defaults = {"run_id": "r", "options": {}, "url": "http://host.docker.internal:5173", "work_path": "/zap/wrk"}
    return Context(**{**defaults, **kw})


def test_baseline_by_default_with_a_browser_for_spas(zap):
    spec = zap.build_run(ctx(app_kind="spa"))
    assert spec.args[0] == "zap-baseline.py" and "-j" in spec.args and "-I" in spec.args
    assert spec.accept_exit_codes == (0, 1, 2)
    assert "-j" not in zap.build_run(ctx(app_kind="web")).args


def test_full_scan_only_when_allowed(zap):
    full = {"mode": "Full: also try attacks"}
    assert zap.build_run(ctx(options=full, active_allowed=True)).args[0] == "zap-full-scan.py"
    assert zap.build_run(ctx(options=full, active_allowed=False)).args[0] == "zap-baseline.py"


def test_api_mode_needs_a_description(zap):
    api = {"mode": "API: check my API description"}
    with pytest.raises(ScanError, match="API description"):
        zap.build_run(ctx(options=api))
    spec = zap.build_run(ctx(options=api, api_spec_url="http://host.docker.internal:5173/openapi.json"))
    assert spec.args[:2] == ["zap-api-scan.py", "-t"] and "openapi" in spec.args


def test_parse_keeps_no_evidence_and_strips_html(zap, tmp_path):
    shutil.copy(FOLDER / "tests" / "reports" / "baseline-report.json", tmp_path / "report.json")
    parsed = zap.parse(tmp_path, ctx(app_kind="spa"))
    text = json.dumps([f.__dict__ for f in parsed.findings])
    assert "SECRET_SESSION_COOKIE" not in text and "<p>" not in text
    assert len(parsed.findings) == 1   # Medium and up by default
    csp = parsed.findings[0]
    assert csp.severity == "medium" and csp.rule_id == "10038"
    assert csp.location == "http://host.docker.internal:5173/ and 2 more pages"
    assert csp.reference_url == "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"
    assert parsed.version == "2.16.0"


def test_everything_shows_low_too(zap, tmp_path):
    shutil.copy(FOLDER / "tests" / "reports" / "baseline-report.json", tmp_path / "report.json")
    parsed = zap.parse(tmp_path, ctx(options={"show": "Everything"}, app_kind="spa"))
    assert [f.severity for f in parsed.findings] == ["medium", "low"]


def test_a_missing_report_fails(zap, tmp_path):
    with pytest.raises(ScanError):
        zap.parse(tmp_path, ctx())
