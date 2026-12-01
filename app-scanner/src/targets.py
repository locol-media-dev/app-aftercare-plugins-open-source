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
        raise TargetError("No folders are allowed for code scans. Set APP_SCANNER_ROOT_1 in .env.")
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
    raise TargetError(f"That folder isn't inside APP_SCANNER_ROOT_* ({shown}).")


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
