# SPDX-License-Identifier: Apache-2.0
"""PERS-15: the bundle's copy of app-scanner pulls the published image."""

import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import pin_bundle_images as pbi  # noqa: E402

LOCAL = "aftercare-app-scanner:local"
IMAGE = "ghcr.io/example/plugins/app-scanner:1.2.3"


@pytest.fixture
def bundle(tmp_path):
    plugins = tmp_path / "plugins"
    shutil.copytree(REPO / "app-scanner", plugins / "app-scanner",
                    ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache", "tests"))
    return plugins


def _code_lines(text):
    return [pbi._code(l) for l in text.splitlines() if pbi._code(l).strip()]


def test_the_real_override_and_manifest_are_pinned(bundle):
    pbi.pin(bundle, "app-scanner", LOCAL, IMAGE)
    override = (bundle / "app-scanner/compose/docker-compose.app-scanner.yml").read_text(encoding="utf-8")
    code = _code_lines(override)
    assert not any("build:" in l for l in code)
    assert not any(LOCAL in l for l in code)
    images = [l.strip() for l in code if l.strip().startswith("image:")]
    # The framework and its init service both run the published image.
    assert images.count(f"image: {IMAGE}") == 2
    # The socket proxy is untouched.
    assert any("docker-socket-proxy" in l for l in images)
    manifest = (bundle / "app-scanner/aftercare-install.yaml").read_text(encoding="utf-8")
    assert "\nbuild: pull\n" in manifest and "\nbuild: local" not in manifest


def test_the_rest_of_the_service_survives(bundle):
    pbi.pin(bundle, "app-scanner", LOCAL, IMAGE)
    override = (bundle / "app-scanner/compose/docker-compose.app-scanner.yml").read_text(encoding="utf-8")
    # The init service keeps its command and volumes after the build block goes.
    init = override.split("app-scanner-init:", 1)[1].split("app-scanner-docker:", 1)[0]
    assert "command:" in init and "volumes:" in init and "restart:" in init
    # Comments are kept for the owner who reads the file.
    assert "# SPDX-License-Identifier: Apache-2.0" in override


def test_inline_build_is_removed_too():
    text = "services:\n  x:\n    build: ./x\n    image: local:tag\n"
    assert pbi.pin_override(text, "local:tag", IMAGE) == f"services:\n  x:\n    image: {IMAGE}\n"


def test_an_override_that_never_names_the_local_image_fails():
    with pytest.raises(pbi.PinError, match="no image: line"):
        pbi.pin_override("services:\n  x:\n    image: other:tag\n", LOCAL, IMAGE)


def test_a_manifest_without_build_local_fails_and_nothing_is_written(bundle):
    manifest = bundle / "app-scanner/aftercare-install.yaml"
    manifest.write_text(manifest.read_text(encoding="utf-8").replace("build: local", "build: pull"),
                        encoding="utf-8")
    override = bundle / "app-scanner/compose/docker-compose.app-scanner.yml"
    before = override.read_text(encoding="utf-8")
    with pytest.raises(pbi.PinError, match="build: local"):
        pbi.pin(bundle, "app-scanner", LOCAL, IMAGE)
    assert override.read_text(encoding="utf-8") == before


def test_main_reports_failure_in_plain_words(tmp_path, capsys):
    assert pbi.main([str(tmp_path), "app-scanner", LOCAL, IMAGE]) == 1
    assert "can't pin app-scanner" in capsys.readouterr().err
