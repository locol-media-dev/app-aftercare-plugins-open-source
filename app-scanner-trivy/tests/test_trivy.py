# SPDX-License-Identifier: Apache-2.0
"""Trivy's adapter: the command it builds and what it keeps from a report. No Docker."""

import json
from pathlib import Path

import pytest

from scanner_api import Context, load_scanner

FOLDER = Path(__file__).resolve().parents[1]
REPORT = json.loads((FOLDER / "tests" / "reports" / "fs-report.json").read_text(encoding="utf-8"))
SECRET_VALUE = "AKIAIOSFODNN7EXAMPLE"


@pytest.fixture
def trivy():
    return load_scanner(FOLDER)


def ctx(**options):
    return Context(run_id="r", options=options, has_code=True, cache_path="/cache")


def test_manifest_is_pinned_and_passive(trivy):
    assert trivy.image.startswith("aquasec/trivy:") and "latest" not in trivy.image
    assert trivy.needs == ["code"] and trivy.manifest["active_options"] == []


def test_defaults_build_the_documented_command(trivy):
    args = trivy.build_run(ctx(look_for=["Vulnerable packages", "Secrets", "Risky config"],
                               show="Serious only (High and Critical)", fixable_only="Yes")).args
    assert args[:2] == ["fs", "/src"]
    assert args[args.index("--scanners") + 1] == "vuln,secret,misconfig"
    assert args[args.index("--severity") + 1] == "HIGH,CRITICAL"
    assert "--ignore-unfixed" in args and "--skip-dirs" in args
    # Skipped at any depth (FrontEnd/node_modules), not only at the top of /src.
    skipped = args[args.index("--skip-dirs") + 1].split(",")
    assert "**/node_modules" in skipped and "**/.venv" in skipped


def test_options_change_the_command(trivy):
    args = trivy.build_run(ctx(look_for=["Secrets"], show="Everything", fixable_only="No")).args
    assert args[args.index("--scanners") + 1] == "secret"
    assert "--ignore-unfixed" not in args


def test_a_failed_database_download_retries_with_the_cache(trivy):
    from launcher.base import Outcome
    retry = trivy.fallback(Outcome(exit_code=1, log_tail="FATAL failed to download vulnerability DB"), ctx())
    assert retry is not None and "--skip-db-update" in retry.args
    assert trivy.fallback(Outcome(exit_code=1, log_tail="something else"), ctx()) is None


def test_parse_keeps_no_secret_or_code(trivy, tmp_path):
    (tmp_path / "report.json").write_text(json.dumps(REPORT), encoding="utf-8")
    parsed = trivy.parse(tmp_path, ctx())
    text = json.dumps([f.__dict__ for f in parsed.findings])
    assert SECRET_VALUE not in text and "aws_access_key_id" not in text
    by_rule = {f.rule_id: f for f in parsed.findings}
    assert by_rule["CVE-2021-23337"].fix == "Upgrade lodash to 4.17.21 or later."
    assert by_rule["aws-access-key-id"].location == ".env.example:3"
    assert "rotate the key" in by_rule["aws-access-key-id"].fix
    assert by_rule["AVD-DS-0002"].location == "Dockerfile:1"
    assert parsed.message == ("Checked 1 lockfile, 1 config file and the code for secrets. "
                              "Showing High and Critical problems that have a fix.")


def test_no_lockfile_says_so(trivy, tmp_path):
    (tmp_path / "report.json").write_text(json.dumps({"Results": []}), encoding="utf-8")
    message = trivy.parse(tmp_path, ctx()).message
    assert message.startswith("No lockfiles found")
    assert "Checked 0 config files and the code for secrets." in message


def clean(*targets):
    """A report with these (Class, Target) results and nothing found in any of them."""
    return {"Results": [{"Target": t, "Class": c} for c, t in targets]}


def test_a_clean_result_says_what_was_checked(trivy, tmp_path):
    # The case that prompted this: "nothing found" from two files in a large folder.
    (tmp_path / "report.json").write_text(json.dumps(clean(
        ("lang-pkgs", "a/package-lock.json"), ("lang-pkgs", "b/uv.lock"),
        ("config", "Dockerfile"))), encoding="utf-8")
    parsed = trivy.parse(tmp_path, ctx(show="Everything", fixable_only="No"))
    assert parsed.findings == []
    assert parsed.message == ("Checked 2 lockfiles, 1 config file and the code for secrets. "
                              "Showing problems of every severity.")


def test_the_message_follows_what_was_asked_for(trivy, tmp_path):
    (tmp_path / "report.json").write_text(json.dumps(clean(("config", "Dockerfile"))), encoding="utf-8")
    assert trivy.parse(tmp_path, ctx(look_for=["Risky config"], show="Medium and up")).message == \
        "Checked 1 config file. Showing Medium, High and Critical problems that have a fix."
    # Packages not asked for: no lockfile nag.
    assert "lockfile" not in trivy.parse(tmp_path, ctx(look_for=["Secrets"])).message


def test_the_message_names_no_paths(trivy, tmp_path):
    (tmp_path / "report.json").write_text(json.dumps(clean(
        ("lang-pkgs", "private-client/package-lock.json"))), encoding="utf-8")
    assert "private-client" not in trivy.parse(tmp_path, ctx()).message
