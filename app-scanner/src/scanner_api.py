# SPDX-License-Identifier: Apache-2.0
"""The interface a scanner plugin implements, and the loader that finds them.

A scanner plugin is one folder (app-scanner-<id>/, docs/writing-a-scanner.md):

    scanner.yaml   what it is: id, name, image (pinned), needs, explanation, questions,
                   defaults, limits, where it wants /work and its cache, and which of its
                   options are *active* (they attack the target, so they need permission)
    scanner.py     build_run(ctx) -> RunSpec        how to run one scan
                   parse(report_dir, ctx) -> Parsed how to read what it wrote
                   optional: prepare(ctx, state) -> list[RunSpec]  steps before the scan
                   optional: fallback(failure, ctx) -> RunSpec|None a second try
                   optional (PERS-06):
                     progress(line) -> int|None       a percentage from one output line
                     output_filter(line) -> str|None  what of a line may be shown; None drops
                                                      it (findings, extracted values)
                     explain_failure(outcome) -> str|None  a failure, in plain words

    scanner.yaml may also say (PERS-06):
      prepare_label: "Downloading Nuclei's checks"   the step shown while prepare() runs
      expect: {path: templates, min_files: 100}      prepare() only counts as done when the
                                                     cache holds that many files under path

What a scanner can't do, by construction: RunSpec has no field for an image, a mount,
a network, privileges or the host. The framework decides all of those (launcher/):
the scanner's own pinned image, the code read-only at /src when it needs code, a
per-run work folder, its own cache volume, the isolated targets network. A scanner only
says what to run inside that box.

Scanner plugins are trusted code: they run in the framework's process, which holds
container-launch power. Install only scanners you'd install as programs.
"""

import importlib.util
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

import yaml

SEVERITIES = ("critical", "high", "medium", "low", "info")
_ID = re.compile(r"^[a-z0-9-]{1,40}$")
_IMAGE = re.compile(r"^[a-z0-9./_-]+(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?$")


@dataclass
class RunSpec:
    """One container run. Everything else about the container is the framework's choice."""
    args: list
    env: dict = field(default_factory=dict)
    timeout_seconds: Optional[int] = None      # default: the scanner's limit, else the framework's
    accept_exit_codes: tuple = (0,)
    entrypoint: Optional[list] = None          # only when the image's own must be replaced


@dataclass
class Finding:
    severity: str
    title: str
    location: str = ""
    rule_id: str = ""
    fix: str = ""
    reference_url: Optional[str] = None


@dataclass
class Parsed:
    findings: list
    message: str = ""                          # one line shown with the result
    version: str = ""


@dataclass
class Context:
    """What a scanner sees of one run. Paths and URLs are already checked and rewritten."""
    run_id: str
    options: dict
    url: Optional[str] = None                  # the address to scan, rewritten for the container
    api_spec_url: Optional[str] = None
    app_kind: str = "unknown"
    has_code: bool = False                     # the code is at /src (read-only)
    active_allowed: bool = False               # active options may be used for this target
    work_path: str = "/work"                   # where the run's work folder is mounted
    cache_path: Optional[str] = None
    prepared_at: Optional[float] = None        # when prepare() steps last all succeeded
    prepare_failed: bool = False               # this run's prepare() steps didn't all succeed
    output: str = ""                           # what the scan printed, unfiltered (its start and
                                               # end); set before parse(), for what it says
                                               # but doesn't write to the report


class ScanError(Exception):
    """A scan failed in a way the owner should be told about. The message is shown."""


class ScanSkipped(Exception):
    """Not a failure: the target wasn't there (an app not running). The message is shown."""


@dataclass
class Scanner:
    id: str
    folder: Path
    manifest: dict
    build_run: Callable
    parse: Callable
    prepare: Optional[Callable] = None
    fallback: Optional[Callable] = None
    progress: Optional[Callable] = None          # PERS-06
    output_filter: Optional[Callable] = None
    explain_failure: Optional[Callable] = None

    @property
    def image(self) -> str:
        return self.manifest["image"]

    @property
    def name(self) -> str:
        return str(self.manifest.get("name") or self.id)

    @property
    def prepare_label(self) -> str:
        return str(self.manifest.get("prepare_label") or f"Getting {self.name} ready")

    @property
    def expect(self) -> Optional[dict]:
        """{path, min_files} under the cache that a finished prepare() must leave, or None."""
        raw = self.manifest.get("expect")
        if not isinstance(raw, dict) or not self.cache_path:
            return None
        path = str(raw.get("path", "")).strip("/")
        if not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", path) or ".." in path.split("/"):
            return None
        try:
            minimum = max(1, int(raw.get("min_files", 1)))
        except (TypeError, ValueError):
            minimum = 1
        return {"path": f"{self.cache_path.rstrip('/')}/{path}", "min_files": minimum}

    @property
    def needs(self) -> list:
        return [n for n in self.manifest.get("needs", []) if n in ("code", "url")]

    @property
    def limits(self) -> dict:
        return self.manifest.get("limits") or {}

    @property
    def work_path(self) -> str:
        return self.manifest.get("work_path", "/work")

    @property
    def cache_path(self) -> Optional[str]:
        return (self.manifest.get("cache") or {}).get("path")

    def active_requested(self, options: dict) -> bool:
        """Whether these options ask for anything marked active in the manifest."""
        for rule in self.manifest.get("active_options") or []:
            value = options.get(rule.get("question"))
            wanted = rule.get("values") or []
            if (isinstance(value, list) and set(value) & set(wanted)) or value in wanted:
                return True
        return False

    def passive_options(self, options: dict) -> dict:
        """The options with every active choice replaced by the question's first option."""
        out = dict(options)
        questions = {q["id"]: q for q in self.manifest.get("questions") or []}
        for rule in self.manifest.get("active_options") or []:
            qid, wanted = rule.get("question"), set(rule.get("values") or [])
            value = out.get(qid)
            if isinstance(value, list):
                out[qid] = [v for v in value if v not in wanted]
            elif value in wanted:
                options_list = [o for o in (questions.get(qid) or {}).get("options", []) if o not in wanted]
                out[qid] = options_list[0] if options_list else None
        return out

    def catalogue_entry(self) -> dict:
        """This scanner as scanner.catalogue describes it (contract 1.4)."""
        m = self.manifest
        return {
            "id": self.id, "name": m["name"], "category": m.get("category", "Security"),
            "summary": m.get("summary", ""), "explanation": m.get("explanation", ""),
            "not_checked": m.get("not_checked", ""), "needs": self.needs,
            "questions": m.get("questions") or [], "defaults": m.get("defaults") or {},
        }


class ScannerLoadError(Exception):
    pass


def _check_manifest(manifest: dict, folder: Path) -> None:
    if not isinstance(manifest, dict):
        raise ScannerLoadError(f"{folder.name}: scanner.yaml must be a mapping")
    if not _ID.match(str(manifest.get("id", ""))):
        raise ScannerLoadError(f"{folder.name}: id must match ^[a-z0-9-]{{1,40}}$")
    if not manifest.get("name"):
        raise ScannerLoadError(f"{folder.name}: name is required")
    image = str(manifest.get("image", ""))
    if not _IMAGE.match(image) or ":" not in image.split("/")[-1] and "@" not in image:
        raise ScannerLoadError(f"{folder.name}: image must be pinned (repo:tag, ideally @sha256:...)")
    if "latest" in image.split("@")[0].split(":")[-1:]:
        raise ScannerLoadError(f"{folder.name}: image must not use :latest")


def load_scanner(folder: Path) -> Scanner:
    """One scanner plugin from its folder. Raises ScannerLoadError with a reason."""
    try:
        manifest = yaml.safe_load((folder / "scanner.yaml").read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise ScannerLoadError(f"{folder.name}: can't read scanner.yaml ({type(e).__name__})")
    _check_manifest(manifest, folder)
    spec = importlib.util.spec_from_file_location(f"scanner_{manifest['id'].replace('-', '_')}",
                                                  folder / "scanner.py")
    if spec is None or spec.loader is None:
        raise ScannerLoadError(f"{folder.name}: scanner.py is missing")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as e:
        raise ScannerLoadError(f"{folder.name}: scanner.py failed to load ({type(e).__name__}: {e})")
    if not callable(getattr(module, "build_run", None)) or not callable(getattr(module, "parse", None)):
        raise ScannerLoadError(f"{folder.name}: scanner.py needs build_run(ctx) and parse(report_dir, ctx)")
    return Scanner(id=manifest["id"], folder=folder, manifest=manifest, build_run=module.build_run,
                   parse=module.parse, prepare=getattr(module, "prepare", None),
                   fallback=getattr(module, "fallback", None),
                   progress=_optional(module, "progress"), output_filter=_optional(module, "output_filter"),
                   explain_failure=_optional(module, "explain_failure"))


def _optional(module, name: str) -> Optional[Callable]:
    hook = getattr(module, name, None)
    return hook if callable(hook) else None


def load_all(scanners_dir: Path, wanted: list) -> dict:
    """{id: Scanner} for each wanted id with a folder app-scanner-<id> (or <id>). Logs failures."""
    loaded = {}
    for scanner_id in wanted:
        folder = next((f for f in (scanners_dir / f"app-scanner-{scanner_id}", scanners_dir / scanner_id)
                       if (f / "scanner.yaml").exists()), None)
        if folder is None:
            print(f"[app-scanner] scanner {scanner_id!r} not found under {scanners_dir}; left out")
            continue
        try:
            scanner = load_scanner(folder)
        except ScannerLoadError as e:
            print(f"[app-scanner] {e}; left out")
            continue
        if scanner.id != scanner_id:
            print(f"[app-scanner] {folder.name}: id {scanner.id!r} doesn't match {scanner_id!r}; left out")
            continue
        if "@sha256:" not in scanner.image:
            print(f"[app-scanner] {scanner.id}: image {scanner.image} isn't pinned by digest. "
                  f"Run scripts/pin-images.sh to pin it.")
        loaded[scanner.id] = scanner
    return loaded
