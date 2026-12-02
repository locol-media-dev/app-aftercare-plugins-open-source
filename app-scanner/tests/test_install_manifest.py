# SPDX-License-Identifier: Apache-2.0
"""PERS-12: the install manifest core's installer reads. Core validates it in full
(contract/install/); this checks the parts that tie it to this folder."""

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]

MANIFEST = yaml.safe_load((ROOT / "aftercare-install.yaml").read_text(encoding="utf-8"))
SCHEMA = json.loads((ROOT / "contract" / "install" / "install-manifest.schema.json").read_text(encoding="utf-8"))


def test_manifest_has_only_known_fields_and_this_format():
    assert set(MANIFEST) <= set(SCHEMA["properties"])
    assert set(SCHEMA["required"]) <= set(MANIFEST)
    assert MANIFEST["install_manifest"] == SCHEMA["properties"]["install_manifest"]["const"]


def test_manifest_points_at_this_folders_files_and_they_agree():
    entry_file = ROOT / MANIFEST["plugins_yaml_entry"]
    (entry,) = yaml.safe_load(entry_file.read_text(encoding="utf-8"))["plugins"]
    assert entry["name"] == MANIFEST["name"] == "app-scanner"
    assert entry["url"].startswith(f"http://{MANIFEST['http_host']}:")
    override = yaml.safe_load((ROOT / MANIFEST["compose_override"]).read_text(encoding="utf-8"))
    assert MANIFEST["http_host"] in override["services"]
    assert MANIFEST["build"] == "local"
    assert "after_start" not in MANIFEST       # nothing to sign in to


def test_questions_set_what_the_override_reads():
    override = (ROOT / MANIFEST["compose_override"]).read_text(encoding="utf-8")
    for question in MANIFEST["questions"]:
        assert "${" + question["key"] + ":-" in override
        assert not question["key"].startswith(("AFTERCARE_", "COMPOSE_"))
