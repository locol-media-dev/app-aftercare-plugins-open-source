# SPDX-License-Identifier: Apache-2.0
"""Pin a plugin in a release bundle to its published image (PERS-15).

The repository copy of a plugin builds its image on the owner's computer: the Compose
override has a `build:` block and the install manifest says `build: local`. A release
bundle should pull the image GitHub already built instead. This rewrites the bundle's
copy only:

- every `build:` entry in the override is removed (with its block), because the
  installer pulls with `docker compose pull --ignore-buildable`, which skips any
  service that can still be built;
- every `image: <local tag>` names the published image instead;
- the manifest's `build: local` becomes `build: pull`.

Plain text, not a YAML round trip, so the files' comments survive for the owner who
reads them. In exchange it checks its own work and exits non-zero when a rewrite didn't
land (a renamed key, a reindented file), rather than ship a bundle that still builds.

    python tools/pin_bundle_images.py <bundle>/plugins app-scanner \\
        aftercare-app-scanner:local ghcr.io/owner/repo/app-scanner:1.2.3
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

_BUILD = re.compile(r"^(?P<indent>\s+)build:(?P<rest>.*)$")
_IMAGE = re.compile(r"^(?P<lead>\s+image:\s*)(?P<image>\S+)\s*$")
_MANIFEST_BUILD = re.compile(r"^build:\s*local\s*$", re.MULTILINE)


class PinError(Exception):
    pass


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _code(line: str) -> str:
    """The line without a trailing comment, for the checks."""
    return line.split("#", 1)[0].rstrip()


def pin_override(text: str, local_image: str, image: str) -> str:
    out: list[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _BUILD.match(line)
        if m:
            depth = len(m.group("indent"))
            i += 1
            # A block form: drop the deeper lines under it (blank lines included).
            while i < len(lines) and (not lines[i].strip() or _indent(lines[i]) > depth):
                if not lines[i].strip() and i + 1 < len(lines) and _indent(lines[i + 1]) <= depth:
                    break
                i += 1
            continue
        m = _IMAGE.match(line)
        if m and m.group("image") == local_image:
            line = f"{m.group('lead')}{image}"
        out.append(line)
        i += 1
    result = "\n".join(out) + ("\n" if text.endswith("\n") else "")

    code = [_code(l) for l in result.splitlines()]
    if any(_BUILD.match(l) for l in code):
        raise PinError("the override still has a build: entry")
    if any(local_image in l for l in code):
        raise PinError(f"the override still names {local_image}")
    if not any(_IMAGE.match(l) and image in l for l in code):
        raise PinError(f"no image: line was pinned to {image}")
    return result


def pin_manifest(text: str) -> str:
    result, count = _MANIFEST_BUILD.subn("build: pull", text)
    if count != 1:
        raise PinError("the install manifest has no top-level 'build: local' line")
    return result


def pin(plugins_dir: Path, plugin: str, local_image: str, image: str) -> None:
    folder = plugins_dir / plugin
    manifest_path = folder / "aftercare-install.yaml"
    if not manifest_path.is_file():
        raise PinError(f"{manifest_path} doesn't exist")
    manifest = manifest_path.read_text(encoding="utf-8")
    m = re.search(r"^compose_override:\s*(\S+)\s*$", manifest, re.MULTILINE)
    if not m:
        raise PinError(f"{manifest_path} names no compose_override")
    override_path = folder / m.group(1)
    override = override_path.read_text(encoding="utf-8")
    # Both are checked before either is written, so a failure leaves the bundle as it was.
    new_override = pin_override(override, local_image, image)
    new_manifest = pin_manifest(manifest)
    override_path.write_text(new_override, encoding="utf-8", newline="\n")
    manifest_path.write_text(new_manifest, encoding="utf-8", newline="\n")


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__.strip().splitlines()[-2].strip(), file=sys.stderr)
        return 2
    plugins_dir, plugin, local_image, image = argv
    try:
        pin(Path(plugins_dir), plugin, local_image, image)
    except (PinError, OSError) as e:
        print(f"Error: can't pin {plugin} to {image}: {e}", file=sys.stderr)
        return 1
    print(f"Pinned {plugin} to {image}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
