# SPDX-License-Identifier: Apache-2.0
"""No folder shared with the scanner (PERS-19): what "accept every default" leaves. My Apps
and the installer's summary say so in plain words, with the step that fixes it."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import targets
from test_framework import hook, scan_data

ROOT = Path(__file__).resolve().parents[1]
posix_only = pytest.mark.skipif(sys.platform == "win32" or not shutil.which("bash"),
                                reason="runs the bash script with a fake docker")


@pytest.fixture
def no_folder(env, monkeypatch):
    for slot in (1, 2, 3):
        monkeypatch.delenv(f"APP_SCANNER_ROOT_{slot}", raising=False)
    return env


def test_the_message_says_what_still_works_and_how_to_fix_it():
    for words in ("No folder on this computer is shared", "websites and public git URLs",
                  "-Reconfigure", "--reconfigure"):
        assert words in targets.NO_FOLDER


def test_messages_fit_cores_300_character_limit():
    # Core trims longer ones mid-sentence (contract: message, max 300 characters).
    assert len(targets.NO_FOLDER) <= 300
    assert len(targets.not_shared("C:/code")) <= 300
    long = ", ".join(["C:/Users/someone/with/a/very/long/path/to/their/projects/folder"] * 3)
    assert len(targets.not_shared(long)) <= 300 and "-Reconfigure" in targets.not_shared(long)


def test_the_catalogue_says_it_for_code_checks(no_folder):
    answer = hook(no_folder, "scanner.catalogue", {"user_id": "u1"}).json()
    trivy = next(s for s in answer["scanners"] if s["id"] == "trivy")
    assert trivy["message"] == targets.NO_FOLDER


def test_a_code_scan_is_refused_with_it(no_folder):
    answer = hook(no_folder, "scan.requested", scan_data()).json()
    assert answer["accepted"] is False and answer["message"] == targets.NO_FOLDER


def test_browse_says_it(no_folder):
    answer = hook(no_folder, "scanner.folders", {"user_id": "u1"}).json()
    assert answer["folders"] == [] and answer["message"] == targets.NO_FOLDER


def test_the_manifest_runs_the_check_after_start():
    text = (ROOT / "aftercare-install.yaml").read_text(encoding="utf-8")
    assert "ps1: setup/after-start.ps1" in text and "sh: setup/after-start.sh" in text
    for name in ("after-start.ps1", "after-start.sh"):
        assert (ROOT / "setup" / name).is_file()
    assert b"\r\n" not in (ROOT / "setup" / "after-start.sh").read_bytes()


def test_after_start_ps1_parses():
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if not shell:
        pytest.skip("PowerShell isn't available")
    path = ROOT / "setup" / "after-start.ps1"
    check = ("$errors = $null; [System.Management.Automation.Language.Parser]::ParseFile("
             f"'{path}', [ref]$null, [ref]$errors) | Out-Null; "
             "if ($errors) { $errors | ForEach-Object { $_.Message }; exit 1 }")
    result = subprocess.run([shell, "-NoProfile", "-Command", check], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def run_after_start(tmp_path, roots=None, reachable=True):
    """after-start.sh with a fake docker: `printenv APP_SCANNER_ROOT_<n>` answers from
    roots, or fails as if the scanner were down."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    roots = roots or {}
    cases = "".join(f'  *APP_SCANNER_ROOT_{n}) echo "{v}" ;;\n' for n, v in roots.items())
    body = ("#!/bin/sh\n" + ("exit 1\n" if not reachable else
            'case "$*" in\n' + cases + "  *) echo ;;\nesac\n"))
    docker = bin_dir / "docker"
    docker.write_text(body)
    docker.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:/usr/bin:/bin"}
    return subprocess.run(["bash", str(ROOT / "setup" / "after-start.sh")], cwd=tmp_path, env=env,
                          capture_output=True, text=True)


@posix_only
def test_after_start_is_quiet_when_a_folder_is_shared(tmp_path):
    done = run_after_start(tmp_path, roots={2: "/home/me/code"})
    assert done.returncode == 0 and "No folder" not in done.stdout


@posix_only
def test_after_start_says_how_to_share_one(tmp_path):
    done = run_after_start(tmp_path)
    assert done.returncode == 1
    assert "No folder on this computer is shared" in done.stdout and "--reconfigure" in done.stdout


@posix_only
def test_after_start_never_fails_an_install_on_a_guess(tmp_path):
    done = run_after_start(tmp_path, reachable=False)
    assert done.returncode == 0 and "Couldn't ask the scanner" in done.stdout
