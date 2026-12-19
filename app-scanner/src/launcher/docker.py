# SPDX-License-Identifier: Apache-2.0
"""One container per scan, through the Docker socket proxy (Compose, PERS-02).

The framework talks to Docker only through `app-scanner-docker`, a socket proxy that
allows the containers, images, networks and volumes endpoints and nothing else (no
exec, no swarm, no secrets, no system). That is a narrower door than the socket, but
not a small one: whoever controls this code can start a container with a host mount,
which is close to root on the host. What keeps it to scans is this module:

- the image is the scanner's own pinned image (scanner.yaml), never one from a request;
- the only mounts are: the code folder read-only at /src, this run's work folder, the
  scanner's own cache volume;
- no privileges: cap_drop ALL, no-new-privileges, a read-only root where the scanner
  allows it, memory, CPU and process/thread (pids) limits;
- the network is the isolated targets network, plus host.docker.internal pointing at
  the host gateway so local apps can be reached;
- every container is labelled with its run and its install, killed at its deadline and
  removed; the start-up sweep for leftovers touches this install's containers only.

Host paths. Bind mounts name paths on the *host*, which this container doesn't know.
So it asks Docker for its own mounts once (the container's id is its hostname): the
host source of /data and of each /roots/<n>. On Docker Desktop that's whatever form
Docker uses there, which is exactly what a bind mount needs.
"""

import socket
import threading
import time

from launcher.base import OUTPUT_HEAD, OUTPUT_TAIL, Box, Launcher, Outcome
from scanner_api import RunSpec
import settings  # noqa: F401  (target_network)

LABEL = "aftercare.app-scanner.run"
# Which install started a scan container (PERS-17). Two installs can share a computer's
# Docker, so the start-up sweep for leftovers must only remove this install's own: the
# label LABEL alone once let a second install's framework kill the first one's scans.
INSTALL_LABEL = "aftercare.app-scanner.install"
HOST_GATEWAY = "host-gateway"


def install_id(data_source: str) -> str:
    """A short, stable id for one install: a hash of where its data folder is on the host.
    Each install has its own folder, so the id differs; the path itself isn't put on
    containers, where `docker ps` would show it."""
    import hashlib
    return hashlib.sha256(data_source.rstrip("/\\").encode("utf-8")).hexdigest()[:16]


class DockerLauncher(Launcher):
    def __init__(self, client=None):
        self._client = client
        self._lock = threading.Lock()
        self._sources = None

    # ---- the client -----------------------------------------------------------

    def client(self):
        with self._lock:
            if self._client is None:
                import docker  # Apache-2.0; reads DOCKER_HOST
                self._client = docker.from_env(timeout=30)
            return self._client

    def available(self) -> bool:
        try:
            return bool(self.client().ping())
        except Exception:
            return False

    def _host_sources(self) -> dict:
        """{mount point in this container: host source} for /data and /roots/<n>."""
        if self._sources is None:
            me = self.client().containers.get(socket.gethostname())
            self._sources = {m["Destination"]: m["Source"] for m in me.attrs.get("Mounts", [])}
        return self._sources

    def _host_path(self, inside: str) -> str:
        """The host path for a path inside this container under one of its mounts."""
        sources = self._host_sources()
        for destination in sorted(sources, key=len, reverse=True):
            if inside == destination or inside.startswith(destination.rstrip("/") + "/"):
                rest = inside[len(destination):].lstrip("/")
                source = sources[destination].rstrip("/\\")
                return f"{source}/{rest}" if rest else source
        raise RuntimeError(f"{inside} isn't under any of this container's mounts")

    def _install(self) -> str:
        """This install's id (install_id), from the host source of /data."""
        return install_id(self._host_sources().get("/data", ""))

    # ---- running ----------------------------------------------------------------

    def _ensure_image(self, image: str) -> None:
        import docker
        client = self.client()
        try:
            client.images.get(image)
        except docker.errors.ImageNotFound:
            # Pulled by its exact reference (tag, and digest when pinned), so what runs is
            # what scanner.yaml names.
            client.images.pull(image)

    def _ensure_network(self, name: str) -> None:
        """The targets network: a plain bridge with internet access and none of App Aftercare's
        services on it. Created here if the Compose file didn't (it has no service of its
        own, so Compose may not)."""
        import docker
        client = self.client()
        try:
            client.networks.get(name)
        except docker.errors.NotFound:
            client.networks.create(name, driver="bridge", labels={"aftercare.app-scanner": "targets"})

    def _ensure_volume(self, name: str) -> None:
        import docker
        client = self.client()
        try:
            client.volumes.get(name)
        except docker.errors.NotFound:
            client.volumes.create(name=name, labels={"aftercare.app-scanner": "cache"})

    def _mounts(self, box: Box) -> list:
        from docker.types import Mount
        mounts = [Mount(target=box.work_path, source=self._host_path(box.work_dir), type="bind",
                        read_only=False)]
        if box.code_inside is not None:
            mounts.append(Mount(target="/src", source=self._host_path(box.code_inside), type="bind",
                                read_only=True))
        if box.cache_volume and box.cache_path:
            self._ensure_volume(box.cache_volume)
            mounts.append(Mount(target=box.cache_path, source=box.cache_volume, type="volume"))
        return mounts

    def needs_pull(self, image: str) -> bool:
        import docker
        try:
            self.client().images.get(image)
            return False
        except docker.errors.ImageNotFound:
            return True
        except Exception:
            return False

    def run(self, box: Box, spec: RunSpec, timeout_seconds: int, on_output=None) -> Outcome:
        client = self.client()
        self._ensure_image(box.image)
        self._ensure_network(settings.target_network())
        kwargs = dict(
            image=box.image, command=[str(a) for a in spec.args], environment=dict(spec.env),
            detach=True, network=settings.target_network(), mounts=self._mounts(box),
            extra_hosts={"host.docker.internal": HOST_GATEWAY},
            cap_drop=["ALL"], security_opt=["no-new-privileges"], read_only=box.read_only_root,
            mem_limit=box.memory, nano_cpus=int(box.cpus * 1_000_000_000), pids_limit=box.pids,
            labels={LABEL: box.run_id, INSTALL_LABEL: self._install(),
                    "aftercare.app-scanner.scanner": box.scanner_id, **box.labels},
            tmpfs={"/tmp": "rw,size=512m"} if box.read_only_root else None,
            user=box.user,
        )
        if spec.entrypoint is not None:
            kwargs["entrypoint"] = spec.entrypoint
        container = client.containers.run(**{k: v for k, v in kwargs.items() if v is not None})
        started = time.monotonic()
        timed_out, exit_code = False, None
        deadline = started + timeout_seconds
        buffer = _OutputBuffer(on_output)
        follower = threading.Thread(target=buffer.follow, args=(container,), daemon=True)
        follower.start()
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    container.kill()
                    break
                try:
                    result = container.wait(timeout=min(30, max(1, int(remaining))))
                    exit_code = int(result.get("StatusCode", -1))
                    break
                except Exception:  # requests' ReadTimeout: still running
                    continue
            follower.join(timeout=5)  # the stream ends with the container; don't wait forever
            output = buffer.text()
            if not output:
                # Following failed (an old proxy, a dropped stream): read what's there.
                try:
                    fallback = _OutputBuffer()
                    fallback.add(container.logs(stdout=True, stderr=True))
                    output = fallback.text()
                except Exception:
                    output = ""
        finally:
            try:
                container.remove(force=True)
            except Exception:
                pass
        lines = output.splitlines()
        return Outcome(exit_code=exit_code, timed_out=timed_out, log_tail="\n".join(lines[-40:]),
                       log_head="\n".join(lines[:40]), output=output, seconds=time.monotonic() - started)

    def remove_leftovers(self) -> int:
        """Remove scan containers a crash or restart left behind: this install's only.
        Ones started before INSTALL_LABEL existed carry no install id, so they're left for
        the owner (docker ps -a --filter label=aftercare.app-scanner.run); each run removes
        its own container when it ends, so only a crash mid-scan leaves one."""
        removed = 0
        try:
            # Two label filters: Docker matches containers that carry both.
            mine = [LABEL, f"{INSTALL_LABEL}={self._install()}"]
            for container in self.client().containers.list(all=True, filters={"label": mine}):
                container.remove(force=True)
                removed += 1
        except Exception as e:
            print(f"[app-scanner] couldn't check for leftover scan containers ({type(e).__name__})")
        return removed


class _OutputBuffer:
    """What a container prints, as it prints it: the first OUTPUT_HEAD bytes and the last
    OUTPUT_TAIL, with a note where the middle was left out (PERS-06).

    Both ends, because a crash says why at the start and then dumps its state: keeping
    only the end once lost a Nuclei crash's reason under 64 KB of goroutine dump.

    Read through the socket proxy's containers endpoint (logs, follow), which it already
    allows: no new permission. The worker throttles what it sends to core.
    """

    def __init__(self, on_output=None):
        self._head = bytearray()
        self._tail = bytearray()
        self._dropped = 0
        self._lock = threading.Lock()
        self._on_output = on_output

    def add(self, chunk: bytes) -> None:
        with self._lock:
            room = OUTPUT_HEAD - len(self._head)
            if room > 0:
                self._head.extend(chunk[:room])
                chunk = chunk[room:]
            self._tail.extend(chunk)
            if len(self._tail) > OUTPUT_TAIL:
                extra = len(self._tail) - OUTPUT_TAIL
                del self._tail[:extra]
                self._dropped += extra

    def follow(self, container) -> None:
        try:
            for chunk in container.logs(stream=True, follow=True, stdout=True, stderr=True):
                self.add(chunk)
                if self._on_output is not None:
                    try:
                        self._on_output(self.text())
                    except Exception:  # progress is nice to have; never stop the scan for it
                        pass
        except Exception:
            return

    def text(self) -> str:
        with self._lock:
            head = bytes(self._head).decode("utf-8", "replace")
            tail = bytes(self._tail).decode("utf-8", "ignore")
            dropped = self._dropped
        if not dropped:
            return head + tail
        # Start the tail on a whole line, and say how much is missing. The note doesn't
        # start with "[", which scanners' output filters treat as a result line.
        newline = tail.find("\n")
        if 0 <= newline < 2048:
            tail = tail[newline + 1:]
        if head and not head.endswith("\n"):
            head += "\n"
        return f"{head}… {max(1, dropped // 1024)} KB of output left out here …\n{tail}"

