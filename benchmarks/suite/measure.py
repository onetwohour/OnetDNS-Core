"""One leg's numbers: a load generator drives the server, and /proc tells what the server's
processes and the upstream's spent in CPU time and memory meanwhile."""

from __future__ import annotations

import contextlib
import math
import os
import random
import re
import signal
import socket
import struct
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

CLK_TCK = os.sysconf("SC_CLK_TCK")
PERCENTILES = (0.5, 0.99, 0.999)
RCODES = ("NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED")
# Source ports the load comes from, as many clients would: with 64, the chance that one of four
# SO_REUSEPORT sockets gets none is 4 * (3/4)^64, below one in ten million.
FLOWS = 64
# dnsperf opens no more than this many connections from a thread.
DNSPERF_FLOWS = 256
# Connections that are to rest open over this many seconds.
OPENING_SECONDS = 2


def process_tree(root: int) -> list[int]:
    """`root` and every process below it; some servers run several processes."""
    children: dict[int, list[int]] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            stat = Path(f"/proc/{entry}/stat").read_text()
        except OSError:
            continue
        parent = int(stat.rsplit(")", 1)[1].split()[1])
        children.setdefault(parent, []).append(int(entry))
    tree, stack = [], [root]
    while stack:
        pid = stack.pop()
        tree.append(pid)
        stack.extend(children.get(pid, ()))
    return tree


def cpu_seconds(pids: list[int]) -> float:
    """User and system time, with that of children the processes reaped: a server that forks for
    each connection pays for those children too."""
    total = 0
    for pid in pids:
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        except OSError:
            continue
        total += sum(map(int, fields[11:15]))
    return total / CLK_TCK


def memory_kib(pids: list[int]) -> tuple[int, int]:
    """Resident and peak resident memory, summed over the processes."""
    rss = peak = 0
    for pid in pids:
        try:
            status = Path(f"/proc/{pid}/status").read_text()
        except OSError:
            continue
        for line in status.splitlines():
            if line.startswith("VmRSS:"):
                rss += int(line.split()[1])
            elif line.startswith("VmHWM:"):
                peak += int(line.split()[1])
    return rss, peak


def own_bytes(pids: list[int]) -> int:
    """Resident memory that comes from no file, summed over the processes."""
    lines = [line for pid in pids for line in Path(f"/proc/{pid}/status").read_text().splitlines()]
    return sum(int(line.split()[1]) << 10 for line in lines if line.startswith("RssAnon:"))


def probe(server: str, name: str, qtype: int, timeout: float = 1.0):
    """Asks once over UDP; returns the rcode and the first answer's RDATA (None without one), or
    None when no answer came."""
    question = b"".join(bytes([len(label)]) + label.encode()
                        for label in name.strip(".").split(".") if label) + b"\0"
    ident = random.getrandbits(16)
    query = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + question + struct.pack("!2H", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.sendto(query, (server, 53))
            while True:
                reply = sock.recv(65535)
                if len(reply) >= 12 and struct.unpack_from("!H", reply)[0] == ident:
                    break
        except OSError:
            return None
    flags, _, answers = struct.unpack_from("!3H", reply, 2)
    rcode = RCODES[flags & 0xF] if flags & 0xF < len(RCODES) else str(flags & 0xF)
    if not answers:
        return rcode, None
    offset = 12 + len(question) + 4
    while reply[offset] and reply[offset] < 0xC0:
        offset += reply[offset] + 1
    offset += 2 if reply[offset] >= 0xC0 else 1
    length = struct.unpack_from("!H", reply, offset + 8)[0]
    return rcode, reply[offset + 10:offset + 10 + length]


@dataclass(frozen=True)
class Load:
    """What the generator sends: a fixed offered rate, or as fast as answers return (`rate`
    None)."""

    queries: Path
    transport: str
    rate: int | None
    seconds: float
    # Queries in flight at most. A closed loop keeps this many; a fixed rate stalls at it.
    outstanding: int
    # One pass over `queries`, ending early if they run out, so no name repeats.
    once: bool = False
    # A new connection for every query over anything but UDP.
    per_connection: bool = False
    flows: int = FLOWS


@dataclass
class Result:
    sent: int = 0
    completed: int = 0
    lost: int = 0
    # Answers that matched no query in flight: a wrong ID, or one after its query was given up.
    unmatched: int = 0
    qps: float = 0.0
    rcodes: dict[str, int] = field(default_factory=dict)
    mean_ms: float = 0.0
    percentiles_ms: dict[str, float] = field(default_factory=dict)
    # Sending time, without the generator's start and the wait for the last answers.
    run_seconds: float = 0.0
    wall_seconds: float = 0.0
    cpu_seconds: float = 0.0
    upstream_cpu_seconds: float = 0.0
    rss_kib: int = 0
    peak_kib: int = 0


def parse(output: str) -> Result:
    """Reads the query statistics. dnsperf follows them, for stream transports, with connection
    statistics in the same line formats, which would otherwise be read as query latencies."""
    result = Result()
    histogram: list[tuple[float, int]] = []
    for line in output.splitlines():
        words = line.split()
        if line.startswith("Connection Statistics:"):
            break
        if line.startswith("  Queries sent:"):
            result.sent = int(words[2])
        elif line.startswith("  Queries completed:"):
            result.completed = int(words[2])
        elif line.startswith("  Queries lost:"):
            result.lost = int(words[2])
        elif line.startswith("  Unmatched answers:"):
            result.unmatched = int(words[2])
        elif line.startswith("  Run time (s):"):
            result.run_seconds = float(words[3])
        elif line.startswith("  Response codes:"):
            result.rcodes = {code: int(count)
                             for code, count in re.findall(r"([A-Z]+) (\d+)", line)}
        elif line.startswith("  Queries per second:"):
            result.qps = float(words[3])
        elif line.startswith("  Average Latency (s):"):
            result.mean_ms = float(words[3]) * 1000
        elif len(words) == 4 and words[1] == "-" and words[2].endswith(":"):
            histogram.append((float(words[2][:-1]), int(words[3])))
    total = sum(count for _, count in histogram)
    for rank in PERCENTILES:
        seen = 0
        for upper, count in histogram:
            seen += count
            if seen >= rank * total:
                # The bucket's upper bound: the rank's latency is at most this.
                result.percentiles_ms[f"p{rank * 100:g}"] = upper * 1000
                break
    return result


def command(load: Load, port: int, threads: int, dnsload: Path) -> list[str]:
    """dnsload sends UDP, DoQ, and DoH3: its threads poll their sockets, so the server never pays
    to wake them. dnsperf, whose threads sleep, sends TCP, DoT, and DoH, which dnsload does not
    speak. Both print the same summary."""
    if load.transport in ("udp", "doq", "doh3"):
        sockets = math.ceil(load.flows / threads)
        # A connection that carries one query has no room for another while it waits.
        outstanding = sockets if load.per_connection else math.ceil(load.outstanding / threads)
        argv = [str(dnsload), "-s", f"127.0.0.1:{port}", "-m", load.transport,
                "-d", str(load.queries), "-T", str(threads), "--sockets", str(sockets),
                "-c", str(outstanding), "-l", f"{load.seconds:g}", "-e"]
        if load.per_connection:
            argv += ["--queries-per-conn", "1"]
    else:
        threads = max(threads, math.ceil(load.flows / DNSPERF_FLOWS))
        argv = ["dnsperf", "-s", "127.0.0.1", "-p", str(port), "-m", load.transport,
                "-d", str(load.queries), "-T", str(threads), "-c", str(max(threads, load.flows)),
                "-q", str(load.outstanding), "-l", f"{load.seconds:g}", "-e",
                "-O", "latency-histogram", "-O", "suppress=timeout,unexpected"]
        if load.transport == "doh":
            argv += ["-O", f"doh-uri=https://127.0.0.1:{port}/dns-query"]
        if load.per_connection:
            argv += ["-O", "num-queries-per-conn=1"]
    if load.rate:
        argv += ["-Q", str(load.rate)]
    if load.once:
        argv += ["-n", "1"]
    return argv


@contextlib.contextmanager
def resting(flows: int, queries: Path, transport: str, port: int, cpus: str, dnsload: Path):
    """Inside, `flows` connections have each asked and rest: their client is stopped."""
    load = Load(queries, transport, rate=flows // OPENING_SECONDS, seconds=3 * OPENING_SECONDS,
                outstanding=flows, flows=flows)
    argv = ["taskset", "-c", cpus, *command(load, port, 1, dnsload)]
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True) as process:
        time.sleep(2 * OPENING_SECONDS)
        process.send_signal(signal.SIGSTOP)
        try:
            yield
        finally:
            process.send_signal(signal.SIGCONT)
        output = process.stdout.read()
    if parse(output).completed < flows:
        raise RuntimeError(f"not every connection was answered: {output.strip()[-500:]}")


def rest_bytes(flows: int, server: int, *client) -> float:
    """What each of `flows` connections that rest adds to the memory of the processes under
    `server` when as many rest already: those fill what the server had freed as it started.
    `client` goes to `resting`."""
    with resting(flows, *client):
        before = own_bytes(process_tree(server))
        with resting(flows, *client):
            return (own_bytes(process_tree(server)) - before) / flows


def run(load: Load, port: int, cpus: str, threads: int, dnsload: Path, server: int,
        upstream: list[int]) -> Result:
    """Sends `load` to the server on `port` from `threads` threads on `cpus`, and charges the
    processes under `server` and `upstream` for the CPU time they spent meanwhile."""
    argv = ["taskset", "-c", cpus, *command(load, port, threads, dnsload)]
    servers = process_tree(server)
    upstreams = [pid for root in upstream for pid in process_tree(root)]
    before = cpu_seconds(servers), cpu_seconds(upstreams)
    start = time.monotonic()
    done = subprocess.run(argv, capture_output=True, text=True, check=False)
    wall = time.monotonic() - start
    servers = process_tree(server)
    if done.returncode != 0:
        raise RuntimeError(
            f"{Path(argv[3]).name} failed: {(done.stderr or done.stdout).strip()[-500:]}")
    result = parse(done.stdout)
    result.wall_seconds = wall
    result.cpu_seconds = cpu_seconds(servers) - before[0]
    result.upstream_cpu_seconds = cpu_seconds(upstreams) - before[1]
    result.rss_kib, result.peak_kib = memory_kib(servers)
    return result
