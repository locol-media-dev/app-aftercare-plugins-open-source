# SPDX-License-Identifier: Apache-2.0
"""Two installs on one computer (PERS-17): no fixed container names, and the start-up
sweep for leftover scan containers removes this install's own only."""

from pathlib import Path

import yaml

from launcher.docker import INSTALL_LABEL, LABEL, DockerLauncher, install_id

ROOT = Path(__file__).resolve().parents[1]


class _Container:
    def __init__(self, labels):
        self.labels = labels
        self.removed = False

    def remove(self, force=False):
        self.removed = True


class _Containers:
    """Enough of docker-py's containers API: get() for this container's own mounts, and
    list() applying label filters the way Docker does (every filter must match)."""

    def __init__(self, data_source, others):
        self.data_source = data_source
        self.others = others

    def get(self, _hostname):
        me = _Container({})
        me.attrs = {"Mounts": [{"Destination": "/data", "Source": self.data_source}]}
        return me

    def list(self, all=False, filters=None):
        wanted = (filters or {}).get("label", [])
        wanted = [wanted] if isinstance(wanted, str) else wanted

        def matches(container):
            for rule in wanted:
                key, _, value = rule.partition("=")
                if key not in container.labels or (value and container.labels[key] != value):
                    return False
            return True
        return [c for c in self.others if matches(c)]


class _Client:
    def __init__(self, containers):
        self.containers = containers


def test_the_install_id_differs_by_data_folder_and_hides_the_path():
    a = install_id("C:/installs/one/data/app-scanner")
    b = install_id("C:/installs/two/data/app-scanner")
    assert a != b and len(a) == 16
    assert a == install_id("C:/installs/one/data/app-scanner/")
    assert "installs" not in a


def test_leftovers_from_another_install_are_left_running():
    here = "/home/me/aftercare-a/data/app-scanner"
    mine = _Container({LABEL: "run-1", INSTALL_LABEL: install_id(here)})
    theirs = _Container({LABEL: "run-2", INSTALL_LABEL: install_id("/home/me/aftercare-b/data/app-scanner")})
    unrelated = _Container({"something": "else"})
    launcher = DockerLauncher(client=_Client(_Containers(here, [mine, theirs, unrelated])))
    assert launcher.remove_leftovers() == 1
    assert mine.removed and not theirs.removed and not unrelated.removed


def test_the_override_sets_no_container_names():
    compose = yaml.safe_load((ROOT / "compose" / "docker-compose.app-scanner.yml").read_text(encoding="utf-8"))
    for name, service in compose["services"].items():
        assert "container_name" not in service, f"{name} has a fixed container_name"
