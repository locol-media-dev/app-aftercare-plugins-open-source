# SPDX-License-Identifier: Apache-2.0
"""Opengrep's adapter: the pins, the commands it builds and what it keeps from a report.
No Docker, no network."""

import json
import re
from pathlib import Path

import pytest

from launcher.base import Outcome
from scanner_api import Context, load_scanner

FOLDER = Path(__file__).resolve().parents[1]
REPORT = (FOLDER / "tests" / "reports" / "report.json").read_text(encoding="utf-8")


@pytest.fixture
def opengrep():
    return load_scanner(FOLDER)


@pytest.fixture
def module(opengrep):
    """scanner.py's globals (the loader doesn't register it in sys.modules)."""
    from types import SimpleNamespace
    return SimpleNamespace(**opengrep.build_run.__globals__)


def ctx(**kwargs):
    defaults = dict(run_id="r", options={}, has_code=True, cache_path="/cache")
    defaults.update(kwargs)
    return Context(**defaults)


def parsed(opengrep, tmp_path, report=REPORT, **options):
    (tmp_path / "report.json").write_text(report if isinstance(report, str) else json.dumps(report),
                                          encoding="utf-8")
    return opengrep.parse(tmp_path, ctx(options=options))


# ---- manifest and pins -----------------------------------------------------------

def test_manifest_is_pinned_and_passive(opengrep):
    m = opengrep.manifest
    assert opengrep.image.startswith("alpine/git:") and "latest" not in opengrep.image
    assert opengrep.needs == ["code"] and m["active_options"] == []
    assert re.fullmatch(r"v\d+\.\d+\.\d+", m["opengrep"]["version"])
    assert all(re.fullmatch(r"[0-9a-f]{64}", s) for s in m["opengrep"]["sha256"].values())
    assert set(m["opengrep"]["sha256"]) == {"x86_64", "aarch64"}
    assert re.fullmatch(r"[0-9a-f]{40}", m["rules"]["commit"])


def test_the_image_is_the_frameworks_clone_image(opengrep):
    # One image to review and pin, and usually already pulled.
    import worker
    assert opengrep.image == worker.GIT_IMAGE


def test_the_expected_folder_is_the_pin_folder(opengrep, module):
    # Bumping a pin must change expect.path, or the framework would trust an old download.
    assert opengrep.manifest["expect"]["path"] == module.PIN
    assert opengrep.expect["path"] == f"/cache/{module.PIN}"


def test_gitlab_ee_rules_and_non_rule_folders_are_never_copied(opengrep):
    folders = opengrep.manifest["rules"]["folders"]
    assert "rules/gitlab" not in folders and "rules" not in folders
    assert not {"mappings", "qa", "spec", "ci", "."} & set(folders)


# ---- prepare ---------------------------------------------------------------------

def test_prepare_passes_every_pin_as_an_argument(opengrep, module):
    (step,) = opengrep.prepare(ctx())
    assert step.entrypoint == ["sh"] and step.args[:2] == ["-c", module.PREPARE_SCRIPT]
    m = opengrep.manifest
    values = step.args[3:]
    assert values[0] == module.PIN
    for pinned in (m["opengrep"]["version"], *m["opengrep"]["sha256"].values(),
                   m["rules"]["tag"], m["rules"]["commit"], *m["rules"]["folders"]):
        assert pinned in values
    # Nothing pinned is pasted into the script itself.
    assert m["rules"]["commit"] not in module.PREPARE_SCRIPT
    assert "sha256sum -c" in module.PREPARE_SCRIPT and "rev-parse HEAD" in module.PREPARE_SCRIPT


def test_prepare_runs_once(opengrep):
    assert opengrep.prepare(ctx(prepared_at=1.0)) == []


# ---- the scan --------------------------------------------------------------------

def test_defaults_build_the_documented_command(opengrep, module):
    spec = opengrep.build_run(ctx(options={"show": "Medium and up", "skip_tests": "Yes"}))
    assert spec.entrypoint == [f"/cache/{module.PIN}/bin/opengrep"]
    args = spec.args
    assert args[0] == "scan" and args[-1] == "/src"
    assert args[args.index("--config") + 1] == f"/cache/{module.PIN}/rules"
    # Results only to the report file, never to the shown output.
    assert "--json" in args and args[args.index("--output") + 1] == "/work/report.json"
    excluded = [args[i + 1] for i, a in enumerate(args) if a == "--exclude"]
    assert "node_modules" in excluded and "tests" in excluded
    assert "auto" not in args and not any(a.startswith(("p/", "r/")) for a in args)
    # Uncommitted code is scanned too, not only files git tracks.
    assert "--no-git-ignore" in args
    assert spec.env["SEMGREP_SEND_METRICS"] == "off"


def test_test_folders_can_be_included(opengrep):
    args = opengrep.build_run(ctx(options={"skip_tests": "No"})).args
    excluded = [args[i + 1] for i, a in enumerate(args) if a == "--exclude"]
    assert "tests" not in excluded and "node_modules" in excluded


def test_needs_code(opengrep):
    from scanner_api import ScanError
    with pytest.raises(ScanError, match="needs the app's code"):
        opengrep.build_run(ctx(has_code=False))


def test_a_failed_first_preparation_fails_in_plain_words(opengrep):
    from scanner_api import ScanError
    with pytest.raises(ScanError, match="Technical details says which"):
        opengrep.build_run(ctx(prepare_failed=True))


def test_explain_failure(opengrep):
    assert "couldn't be read by this version" in opengrep.explain_failure(
        Outcome(exit_code=7, log_tail="[ERROR] invalid configuration file found (1 configs were invalid)"))
    assert opengrep.explain_failure(Outcome(exit_code=2, log_tail="something else")) is None


# ---- the report ------------------------------------------------------------------

def test_parse_keeps_no_code(opengrep, tmp_path):
    findings = parsed(opengrep, tmp_path, show="Everything").findings
    text = json.dumps([f.__dict__ for f in findings])
    for leaked in ("tok_live_51Hxyz", "request.args", "setWebContentsDebuggingEnabled", "math/rand\\\""):
        assert leaked not in text


def test_parse_maps_findings(opengrep, tmp_path):
    by_rule = {f.rule_id: f for f in parsed(opengrep, tmp_path, show="Everything").findings}
    eval_ = by_rule["python_eval_rule-eval"]
    assert eval_.severity == "high"                         # security-severity "High"
    assert eval_.location == "app/views.py:42"
    assert eval_.title.startswith("Improper neutralization")
    assert eval_.reference_url == "https://cwe.mitre.org/data/definitions/95.html"
    assert "ast.literal_eval" in eval_.fix
    assert by_rule["rules_lgpl_java_webview_rule-webview-debugging"].severity == "medium"   # "MEDIUM"
    weak = by_rule["go_crypto_rule-weakrandsource"]
    assert weak.severity == "low"                           # no security-severity: INFO
    assert weak.reference_url == "https://cwe.mitre.org/data/definitions/338.html"


def test_the_default_shows_medium_and_up(opengrep, tmp_path):
    result = parsed(opengrep, tmp_path, show="Medium and up")
    assert sorted(f.severity for f in result.findings) == ["high", "medium"]
    assert result.message == ("The scan finished. Checked 4 files with GitLab's SAST rules v2.10.2. Showing "
                              "Medium, High and Critical problems. Opengrep couldn't fully read 1 file; "
                              "Technical details has more.")
    serious = parsed(opengrep, tmp_path, show="Serious only (High and Critical)")
    assert [f.severity for f in serious.findings] == ["high"]


def test_nothing_scanned_says_so(opengrep, tmp_path):
    result = parsed(opengrep, tmp_path, {"results": [], "errors": [], "paths": {"scanned": []}})
    assert result.findings == [] and result.message.startswith("Found no files in a language")


def test_errors_in_the_report_dont_fail_a_finished_scan(opengrep):
    # Opengrep exits 2 when one rule doesn't load, after a complete scan (seen with
    # v2.1.0 and GitLab's rules v2.10.2). The report decides, not the exit code.
    spec = opengrep.build_run(ctx())
    assert {0, 1, 2, 7}.issubset(spec.accept_exit_codes) and 137 not in spec.accept_exit_codes


def test_a_rule_that_didnt_load_is_named_as_the_rules_problem(opengrep, tmp_path):
    report = json.loads(REPORT)
    report["errors"].append({"type": "Rule parse error", "level": "error", "path": None,
                             "message": "Rule parse error in rule x.csharp_crypto_rule-Certificate"})
    result = parsed(opengrep, tmp_path, report, show="Everything")
    assert result.findings
    assert result.message.startswith("The scan finished.")
    assert result.message.endswith("1 rule wasn't understood by this version of Opengrep and was left out: "
                                   "a problem with the rules, not with your app.")


def test_stopping_before_any_file_is_a_failure(opengrep, tmp_path):
    from scanner_api import ScanError
    report = {"results": [], "paths": {"scanned": []},
              "errors": [{"type": "Invalid rule schema", "level": "error", "path": None, "message": "x"}]}
    with pytest.raises(ScanError, match="before it checked any files"):
        parsed(opengrep, tmp_path, report)


def test_the_message_names_no_paths(opengrep, tmp_path):
    assert "views.py" not in parsed(opengrep, tmp_path).message


def test_no_report_is_a_failure(opengrep, tmp_path):
    from scanner_api import ScanError
    with pytest.raises(ScanError, match="didn't write a report"):
        opengrep.parse(tmp_path, ctx())
