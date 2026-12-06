# SPDX-License-Identifier: Apache-2.0
"""The launcher interface: what one scan container gets, decided by the framework.

A Box is everything about a container except the command, and only the framework
fills it in (worker.py): the scanner's own pinned image, the code folder (read-only at
/src) when the scanner needs code, the run's work folder, the scanner's cache volume,
the targets network, limits. A scanner contributes a RunSpec (args, env, timeout,
accepted exit codes) and nothing else.
"""

from dataclasses import dataclass, field
from typing import Callable, Optional

from scanner_api import RunSpec

OUTPUT_LIMIT = 64 * 1024   # the most of a run's output kept (core keeps the same, CORE-62)
# One container's share of that: its first OUTPUT_HEAD bytes and its last OUTPUT_TAIL.
# The head matters because a crashing program says why first and then dumps its state:
# a Go crash prints "pthread_create failed" and then thousands of lines of goroutines,
# and a tail alone kept only the dump. The two add up to less than OUTPUT_LIMIT so the
# run's other steps ("Downloading the checks") still fit beside it.
OUTPUT_HEAD = 8 * 1024
OUTPUT_TAIL = 48 * 1024

PIDS_DEFAULT = 512         # processes and threads in one scan container: a fork-bomb guard
PIDS_MAX = 4096            # the most a scanner.yaml may ask for (limits.pids)


@dataclass
class Box:
    run_id: str
    scanner_id: str
    image: str
    work_dir: str                    # this run's folder inside the framework container
    work_path: str = "/work"         # where it's mounted in the scan container
    code_inside: Optional[str] = None  # the code folder as this container sees it, mounted at /src
                                       # read-only: under /roots/<n>, or a clone in the work folder
    user: Optional[str] = None       # "uid:gid", when the image's own user won't do
    cache_volume: Optional[str] = None
    cache_path: Optional[str] = None
    memory: str = "1g"
    cpus: float = 1.0
    pids: int = PIDS_DEFAULT          # threads count: Go starts one per blocking file read
    read_only_root: bool = False
    labels: dict = field(default_factory=dict)


@dataclass
class Outcome:
    exit_code: Optional[int]         # None: killed (too long) or never started
    timed_out: bool = False
    log_tail: str = ""               # the last 40 lines, for the scanner's own error handling
    output: str = ""                 # what it printed: the first OUTPUT_HEAD and last OUTPUT_TAIL
                                     # bytes, with a note between when some was left out (PERS-06)
    seconds: float = 0.0             # how long it ran
    log_head: str = ""               # the first 40 lines: where a crash says why


class Launcher:
    """Start a container for `spec` in `box`, wait for it, remove it."""

    def available(self) -> bool:
        raise NotImplementedError

    def needs_pull(self, image: str) -> bool:
        """Whether running `image` will download it first (so the user can be told)."""
        return False

    def run(self, box: Box, spec: RunSpec, timeout_seconds: int,
            on_output: Optional[Callable[[str], None]] = None) -> Outcome:
        """`on_output(text)` is called with everything printed so far, as it arrives
        (stdout and stderr together). It must be quick, and may be called from another
        thread."""
        raise NotImplementedError

    def remove_leftovers(self) -> int:
        """Remove containers a previous run of the framework left behind. Returns how many."""
        return 0
