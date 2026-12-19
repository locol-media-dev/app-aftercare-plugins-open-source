# SPDX-License-Identifier: Apache-2.0
"""Where a scan may point: code folders and addresses (PERS-02).

Folder paths. The owner types a path on *their* computer, e.g. C:\\Users\\me\\code\\app.
This container sees only the allowed roots, mounted read-only at /roots/<n> (settings).
A path is allowed when it starts with a configured root's host path (Windows: any
case, \\ and / alike). The rest is joined under /roots/<n>, symlinks are resolved there,
and the result must exist, be a folder, and still sit under /roots/<n>. A symlink that
leads anywhere else fails closed. What gets mounted into the scanner is the *resolved*
path, relative to the root, so the path checked is the path scanned.

Addresses. Scan containers sit on their own network with none of App Aftercare's services on
it. A local address (localhost, 127.0.0.1, ::1) is rewritten to host.docker.internal,
which the launcher maps to the host gateway, and App Aftercare's own published ports are
refused. A public address must resolve to public addresses only.

Known gap: DNS rebinding between this check and the scanner's own lookup. A hostile
public name could resolve to a private address the second time. Stated in the README.
"""

import ipaddress
import os
import re
import socket
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import urlsplit, urlunsplit

import settings

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"}
HOST_GATEWAY = "host.docker.internal"
_WINDOWS = re.compile(r"^[A-Za-z]:[\\/]")


class TargetError(Exception):
    """The target isn't allowed or doesn't exist. The message is shown to the owner."""

    def __init__(self, message: str, code: str = "target_not_allowed"):
        super().__init__(message)
        self.code = code


@dataclass
class CodeFolder:
    slot: int
    relative: str          # under the root, resolved, forward slashes ("" for the root itself)
    inside: str            # the resolved path inside this container


def _parts(path: str) -> list:
    return [p for p in re.split(r"[\\/]+", path) if p]


def _same(a: str, b: str, windows: bool) -> bool:
    return a.lower() == b.lower() if windows else a == b


def resolve_code_folder(typed: str) -> CodeFolder:
    """The allowed, existing folder `typed` names, or TargetError."""
    roots = settings.roots()
    shown = ", ".join(host for host, _ in roots.values()) or "none set"
    if not roots:
        raise TargetError(NO_FOLDER)
    if "\0" in typed or ".." in _parts(typed):
        raise TargetError("That folder path isn't allowed.")
    for slot, (host, mount) in roots.items():
        windows = bool(_WINDOWS.match(host)) or bool(_WINDOWS.match(typed))
        root_parts, typed_parts = _parts(host), _parts(typed)
        if len(typed_parts) < len(root_parts):
            continue
        if not all(_same(a, b, windows) for a, b in zip(root_parts, typed_parts)):
            continue
        if host.startswith("/") != typed.startswith("/"):
            continue
        rest = typed_parts[len(root_parts):]
        mount_real = os.path.realpath(mount)
        inside = os.path.realpath(os.path.join(mount, *rest))
        if inside != mount_real and not inside.startswith(mount_real + os.sep):
            raise TargetError("That folder links outside the allowed folders.")
        if not os.path.isdir(inside):
            raise TargetError("That folder doesn't exist.", code="target_not_allowed")
        relative = os.path.relpath(inside, mount_real).replace(os.sep, "/")
        return CodeFolder(slot=slot, relative="" if relative == "." else relative, inside=inside)
    raise TargetError(not_shared(shown))


# ---- 📁 Browse… (scanner.folders, contract 2.1, CORE-70 / PERS-14) ---------------------

MAX_LISTED = 500
# Folders nobody keeps an app in, that can hold thousands of entries. Dot-folders
# (.git, .venv, .next…) are skipped too. The owner can still type any of these.
SKIPPED_NAMES = {"node_modules", "__pycache__", "venv"}
_BAD_NAME = re.compile(r"[\x00-\x1f\x7f\\]")


# Shown in My Apps when no folder is shared (PERS-19). The installer's "accept every
# default" run shares none, so this is what a new owner meets first: say what still
# works, and the one step that fixes it. Core trims a message to 300 characters
# (contract: scan.requested, scanner.catalogue), so both stay under that.
MESSAGE_LIMIT = 300
NO_FOLDER = ("No folder on this computer is shared with the scanner yet, so it can't read "
             "code here (websites and public git URLs still work). Run the installer again "
             "with -Reconfigure (bash install.sh --reconfigure) and give your code's folder.")


def not_shared(shown: str) -> str:
    """For a folder outside every shared one. Names the shared folders when they fit."""
    tail = ("Run the installer again with -Reconfigure, or add its folder to .env as "
            "APP_SCANNER_ROOT_2 and run the installer again.")
    message = f"That folder isn't inside a folder shared with the scanner ({shown}). {tail}"
    if len(message) > MESSAGE_LIMIT:
        message = f"That folder isn't inside a folder shared with the scanner. {tail}"
    return message


def _host_path(host_root: str, relative: str) -> str:
    """A folder under a root, written the way the owner wrote the root."""
    sep = "\\" if _WINDOWS.match(host_root) else "/"
    base = host_root.rstrip("\\/")
    if not relative:
        # A bare "/" or "C:\" keeps its separator; anything else loses a trailing one.
        return base if base and not re.fullmatch(r"[A-Za-z]:", base) else host_root
    return base + sep + relative.replace("/", sep)


def list_folders(typed: Optional[str]) -> dict:
    """The scanner.folders answer: {folders: [{name, path}], parent, truncated, message}.

    No path: the allowed roots. A path: the folders directly inside it, after the same
    check a scan gets (resolve_code_folder), so only folders a scan may read are ever
    listed. A folder that links outside its root is left out. Names only, never files,
    and nothing is read inside the folders listed.
    """
    roots = settings.roots()
    if not roots:
        return {"folders": [], "message": NO_FOLDER}
    if not typed:
        return {"folders": [{"name": host, "path": _host_path(host, "")}
                            for host, mount in roots.values() if os.path.isdir(mount)]}
    try:
        folder = resolve_code_folder(typed)
    except TargetError as e:
        return {"folders": [], "message": str(e)}
    host, mount = roots[folder.slot]
    mount_real = os.path.realpath(mount)
    names = []
    try:
        with os.scandir(folder.inside) as entries:
            for entry in entries:
                name = entry.name
                if name.startswith(".") or name in SKIPPED_NAMES or _BAD_NAME.search(name):
                    continue
                try:
                    if not entry.is_dir():  # follows links: a link to a folder counts
                        continue
                except OSError:
                    continue
                real = os.path.realpath(entry.path)
                if real != mount_real and not real.startswith(mount_real + os.sep):
                    continue  # links out of the allowed folder: never offer it
                names.append(name)
    except OSError:
        return {"folders": [], "message": "That folder can't be read."}
    names.sort(key=str.lower)
    rel = folder.relative
    return {
        "folders": [{"name": n, "path": _host_path(host, f"{rel}/{n}" if rel else n)} for n in names[:MAX_LISTED]],
        "parent": _host_path(host, rel.rpartition("/")[0]) if rel else None,
        "truncated": len(names) > MAX_LISTED,
    }


Resolver = Callable[[str], list]


def _resolve(host: str) -> list:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def _port(parts) -> int:
    if parts.port:
        return parts.port
    return 443 if parts.scheme == "https" else 80


def check_url(url: str, local: bool, resolver: Optional[Resolver] = None) -> str:
    """The address rewritten for a scan container, or TargetError.

    `local`: the owner gave it as the app's local address.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        raise TargetError("That address isn't valid.")
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise TargetError("That address isn't valid.")
    host = parts.hostname.lower()
    if local:
        if host not in LOCAL_HOSTS and host != HOST_GATEWAY:
            raise TargetError("A local address must be on this computer (localhost).")
        if _port(parts) in settings.deny_host_ports():
            raise TargetError("That port belongs to App Aftercare itself. Scanners never scan it.")
        netloc = f"{HOST_GATEWAY}:{parts.port}" if parts.port else HOST_GATEWAY
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))
    if parts.scheme != "https":
        raise TargetError("A public address must be https.")
    try:
        addresses = (resolver or _resolve)(host)
    except OSError:
        raise TargetError("That address doesn't resolve.", code="target_not_allowed")
    if not addresses:
        raise TargetError("That address doesn't resolve.")
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        if not ip.is_global:
            raise TargetError("That address points inside a private network, which scanners don't scan.")
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def check_git_url(url: str, resolver: Optional[Resolver] = None) -> str:
    """A public https git URL, or TargetError."""
    checked = check_url(url, local=False, resolver=resolver)
    if not urlsplit(checked).path.strip("/"):
        raise TargetError("That git URL needs a repository path.")
    return checked
