"""The private world the suite runs in: an unprivileged user namespace with its own mounts, where
packages unpacked under a directory appear in place, and two network namespaces joined by a veth
pair. The engines and the load generator share one and meet on loopback, which has no queue; the
servers the engines ask live in the other, and netem on the engines' end of the pair delays and
drops only what crosses to them."""

from __future__ import annotations

import contextlib
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

MARKER = "ONETDNS_SUITE_SANDBOX"
# RFC 2544's network for benchmarks. Loopback addresses would not do: every namespace routes them
# to its own loopback, never over the pair.
PREFIX = 15
NETWORK = f"198.18.0.0/{PREFIX}"
ENGINES = "198.18.0.1"
# The world's servers: the delegation hierarchy's root, TLD, and leaf
# (dns-recurse/generate-delegation.sh), and the forwarding engines' upstream.
ROOT, TLD, LEAF, UPSTREAM = "198.18.1.1", "198.18.2.1", "198.18.3.1", "198.18.4.1"


def run(*argv: str) -> None:
    subprocess.run(argv, check=True)


def host() -> dict:
    """What the results depend on beyond the engines: the CPU, the kernel, and the mean time to open
    a UDP socket bound to a port the kernel picks. A server that opens one per upstream query pays
    that per query, and some hosts trap the call: WSL in mirrored networking mode takes about 11 ms
    for it."""
    samples = 100
    start = time.perf_counter()
    for _ in range(samples):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("0.0.0.0", 0))
    bind_us = (time.perf_counter() - start) / samples * 1e6
    cpuinfo = Path("/proc/cpuinfo").read_text()
    model = re.search(r"^model name\s*:\s*(.+)$", cpuinfo, re.MULTILINE)
    return {"cpu_model": model.group(1) if model else "unknown", "kernel": os.uname().release,
            "bind_us": bind_us}


def enter() -> None:
    """Runs this program again inside the sandbox, unless it is already there."""
    if os.environ.get(MARKER):
        return
    os.environ[MARKER] = "1"
    os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--net", "--mount",
                          *sys.orig_argv])


class Network:
    """Makes the world's namespace and the pair into it; this process stays with the engines."""

    def __init__(self) -> None:
        run("ip", "link", "set", "lo", "up")
        self.engines = os.open("/proc/thread-self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        os.unshare(os.CLONE_NEWNET)
        self.world = os.open("/proc/thread-self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        os.setns(self.engines, os.CLONE_NEWNET)
        subprocess.run(["ip", "link", "add", "engines", "type", "veth", "peer", "name", "world",
                        "netns", f"/proc/self/fd/{self.world}"],
                       check=True, pass_fds=(self.world,))
        run("ip", "address", "add", f"{ENGINES}/{PREFIX}", "dev", "engines")
        run("ip", "link", "set", "engines", "up")
        with self.world_side():
            run("ip", "link", "set", "lo", "up")
            for address in (ROOT, TLD, LEAF, UPSTREAM):
                run("ip", "address", "add", f"{address}/{PREFIX}", "dev", "world")
            run("ip", "link", "set", "world", "up")
        self.delayed = False

    @contextlib.contextmanager
    def world_side(self):
        """Processes started inside run in the world's namespace."""
        os.setns(self.world, os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(self.engines, os.CLONE_NEWNET)

    def condition(self, rtt_ms: float, loss: float) -> None:
        """Queries to the world wait `rtt_ms` and lose `loss` percent; answers come back at once,
        so a round trip takes `rtt_ms` and an exchange fails at `loss` percent. With neither, the
        engines' end has no queue at all. netem keeps its default queue length; `dropped` tells
        whether a run outgrew it."""
        if rtt_ms or loss:
            run("tc", "qdisc", "replace", "dev", "engines", "root", "netem",
                "delay", f"{rtt_ms:g}ms", "loss", f"{loss:g}%")
            self.delayed = True
        elif self.delayed:
            run("tc", "qdisc", "del", "dev", "engines", "root")
            self.delayed = False

    def dropped(self) -> int:
        """Packets netem has dropped so far, lost on purpose or for want of room in its queue."""
        if not self.delayed:
            return 0
        shown = subprocess.run(["tc", "-s", "qdisc", "show", "dev", "engines"], check=True,
                               capture_output=True, text=True).stdout
        counted = re.search(r"dropped (\d+)", shown)
        if counted is None:
            raise RuntimeError(f"tc shows no drop count: {shown!r}")
        return int(counted.group(1))

    def overflowed(self) -> tuple[int, int]:
        """Datagrams the kernel has dropped so far for want of room in a receiving socket's buffer:
        in the engines' namespace, where the engines and the load generator read, and in the
        world's."""
        engines = rcvbuf_errors()
        with self.world_side():
            return engines, rcvbuf_errors()


def rcvbuf_errors() -> int:
    """The UDP RcvbufErrors counter of the calling thread's network namespace."""
    header, values = [line.split()[1:] for line in
                      Path("/proc/thread-self/net/snmp").read_text().splitlines()
                      if line.startswith("Udp:")]
    return int(dict(zip(header, values))["RcvbufErrors"])


def install(root: Path, scratch: Path) -> None:
    """Lays each directory under `root` over its place under /, so programs unpacked there with
    `dpkg -x` find their libraries and data where they were built to look. A directory with
    mounts below it cannot be covered whole, so its subdirectories are covered one by one."""
    mounts = [Path(line.split()[4].replace("\\040", " "))
              for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    layers = 0

    def cover(source: Path, target: Path) -> None:
        nonlocal layers
        if any(target in mount.parents for mount in mounts):
            for child in source.iterdir():
                if (target / child.name).is_dir() and child.is_dir():
                    cover(child, target / child.name)
                else:
                    print(f"suite: cannot place {child} beside mounts under {target}",
                          file=sys.stderr)
            return
        layers += 1
        upper, work = scratch / f"{layers}-upper", scratch / f"{layers}-work"
        upper.mkdir(parents=True)
        work.mkdir()
        run("mount", "-t", "overlay", "overlay", "-o",
            f"lowerdir={source}:{target},upperdir={upper},workdir={work}", str(target))

    for top in sorted(root.iterdir()):
        if top.is_dir() and not top.is_symlink() and Path("/", top.name).is_dir():
            cover(top, Path("/", top.name))
