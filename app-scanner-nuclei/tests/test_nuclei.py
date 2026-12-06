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


DETECTED_NOTHING = ("[INF] Found 1 tags and 0 matches on detection templates on http://x [wappalyzer: 1]\n"
                    "[ERR] http://x Error loading templates: could not find any templates with tech tag\n"
                    "[INF] No results found. Better luck next time!")


def test_detection_that_recognised_nothing_is_not_a_clean_result(nuclei, tmp_path):
    (tmp_path / "report.jsonl").write_text("")
    parsed = nuclei.parse(tmp_path, ctx(options={"detect_stack": "Yes"}, output=DETECTED_NOTHING))
    assert parsed.findings == [] and "didn't recognise your app's tech stack" in parsed.message


def test_without_detection_or_with_findings_there_is_no_such_note(nuclei, tmp_path):
    (tmp_path / "report.jsonl").write_text("")
    assert nuclei.parse(tmp_path, ctx(options={"detect_stack": "No"}, output=DETECTED_NOTHING)).message == ""
    assert nuclei.parse(tmp_path, ctx(options={"detect_stack": "Yes"}, output="[INF] ok")).message == ""


GAVE_UP_OUTPUT = (
    "[INF] Templates clustered: 382 (Reduced 324 Requests)\n"
    '{"duration":"0:01:00","errors":"20","percent":"9","requests":"1500"}\n'
    "[INF] Skipped host.docker.internal:9501 from target list as found unresponsive 30 times\n"
    '{"duration":"0:01:36","errors":"142","percent":"14","requests":"2506"}\n')


def test_local_apps_get_a_larger_error_allowance(nuclei):
    args = nuclei.build_run(ctx(url="http://host.docker.internal:9501")).args
    assert args[args.index("-max-host-error") + 1] == "300"
    assert "-max-host-error" not in nuclei.build_run(ctx(url="https://example.com")).args


def test_a_dropped_target_with_nothing_found_fails_in_plain_words(nuclei, tmp_path):
    (tmp_path / "report.jsonl").write_text("")
    with pytest.raises(ScanError) as failed:
        nuclei.parse(tmp_path, ctx(url="http://host.docker.internal:9501", output=GAVE_UP_OUTPUT))
    message = str(failed.value)
    assert message.startswith("Nuclei stopped partway (at 14%): your app stopped answering 30 times.")
    assert "port forwarding" in message


def test_a_dropped_public_target_doesnt_blame_docker(nuclei, tmp_path):
    (tmp_path / "report.jsonl").write_text("")
    with pytest.raises(ScanError, match="limiting requests"):
        nuclei.parse(tmp_path, ctx(url="https://example.com", output=GAVE_UP_OUTPUT))


def test_a_dropped_target_keeps_what_it_found(nuclei, tmp_path):
    shutil.copy(FOLDER / "tests" / "reports" / "report.jsonl", tmp_path / "report.jsonl")
    parsed = nuclei.parse(tmp_path, ctx(url="http://host.docker.internal:9501", output=GAVE_UP_OUTPUT))
    assert len(parsed.findings) == 2 and parsed.message.startswith("Nuclei stopped partway (at 14%)")


def test_progress_reads_the_json_stats_line(nuclei):
    assert nuclei.progress('{"duration":"0:00:10","percent":"17","requests":"20"}') == 17
    assert nuclei.progress('{"duration":"0:00:10","percent":"9223372036854775808"}') is None
    assert nuclei.progress("[0:00:20] | Templates: 10 | Requests: 50/100 (50%)") == 50


def test_nuclei_asks_for_room_for_its_threads(nuclei):
    assert nuclei.limits["pids"] == 2048
