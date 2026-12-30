#!/usr/bin/env python3
"""The comprehensive benchmark: every engine through every scenario it supports, round after
round, each round in another engine order. README.md describes the scenarios, how to set up the
engines, and how to read the results."""

from __future__ import annotations

import argparse
import functools
import http.server
import json
import math
import os
import resource
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import engines
import fixtures
import measure
import sandbox
from scenarios import MIX, SCENARIOS, Scenario

PORTS = {"udp": engines.PORT, "tcp": engines.PORT, "dot": engines.DOT_PORT, "doh": engines.DOH_PORT,
         "doq": engines.DOT_PORT, "doh3": engines.DOH_PORT}
# Where `cargo build --release --manifest-path tools/dnsload/Cargo.toml` puts the generator.
DNSLOAD = Path(__file__).resolve().parents[2] / "tools/dnsload/target/release/onetdns-dnsload"
# The delegation hierarchy each role recurses through; forwarding needs none.
HIERARCHY = {"recurse": "plain", "validate": "dnssec"}
QTYPE_A, QTYPE_SOA = 1, 6
# Legs run long enough that the generator's start and drain stay a few percent of them; a fixed
# rate runs until its p99 rests on 30 queries above it.
SECONDS = 10
SAMPLES = 3_000
# A closed loop keeps this many queries in flight. Four cores answering a million queries a
# second over loopback's 30 µs round trips need 30 by Little's law; this is four times that, and
# well under the 220 or so small datagrams a socket's default receive buffer holds, so an engine
# that reads them all from one socket drops none.
CLOSED_LOOP = 128
# A dnsload thread sends UDP about as fast as a core of the fastest engine answers, so two for
# each core leave none waiting on the generator; more would only take the host's CPU time from
# it. Any other transport costs a generator thread far more, so it gets every generator CPU.
THREADS_PER_CORE = 2
# The generators give up on a query after this many seconds, dnsperf's default; a fixed rate
# keeps that much in flight so it does not stall behind lost queries.
TIMEOUT = 5
# A dnsload thread tells its queries apart by their 16-bit ID.
IDS_PER_THREAD = 1 << 16
# The realistic mix: the warm pass, and the measured list, which repeats at high rates.
MIX_WARM, MIX_MEASURE = 500_000, 1_000_000
# A warm pass ends when its list does; this only stops one an engine stalled.
WARM_SECONDS = 300
# An idle engine is watched this long before its memory is read, so work it started in the
# background has finished.
IDLE_SECONDS = 10
# An engine may take this long to answer, a million-rule list and a signed hierarchy loaded.
READY_SECONDS = 600


@dataclass(frozen=True)
class Cpus:
    world: list[int]
    server: list[int]
    generator: list[int]


def cpu_list(cpus: list[int]) -> str:
    return ",".join(map(str, cpus))


def cpu_set(text: str) -> list[int]:
    """CPUs in the kernel's list format, such as 0-3,8."""
    cpus = []
    for part in text.strip().split(","):
        first, _, last = part.partition("-")
        cpus += range(int(first), int(last or first) + 1)
    return cpus


def layout(cores: int) -> Cpus:
    """Whole physical cores, as the kernel groups CPUs into them: enough for two CPUs for the
    upstream servers and this program, then for the most any scenario gives an engine, and the
    rest for the generator. No two share a core's execution units; an engine given fewer CPUs
    than its cores have leaves the others idle."""
    physical: dict[int, list[int]] = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        siblings = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
        physical.setdefault(min(cpu_set(siblings.read_text())) if siblings.exists() else cpu,
                            []).append(cpu)
    left = list(physical.values())

    def take(count: int) -> list[int]:
        taken: list[int] = []
        while len(taken) < count and left:
            taken += left.pop(0)
        return taken

    world, server = take(2), take(cores)
    generator = [cpu for core in left for cpu in core]
    if len(world) < 2 or len(server) < cores or not generator:
        raise SystemExit(f"needs two cores' worth of CPUs, {cores} more, and one for the "
                         f"generator, each on cores of their own; has {len(physical)} cores")
    return Cpus(world, server, generator)


def wait(ready, process: subprocess.Popen, seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while not ready():
        if process.poll() is not None:
            raise RuntimeError(f"exited with status {process.returncode}")
        if time.monotonic() > deadline:
            raise RuntimeError(f"not ready after {seconds} seconds")
        time.sleep(0.05)


def stop(process: subprocess.Popen) -> None:
    """Stops the process and everything it started."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=15)
    except ProcessLookupError:
        pass
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def answered(reply) -> bool:
    return reply is not None and reply[0] == "NOERROR" and reply[1] is not None


def blocked(reply) -> bool:
    return reply is not None and (reply[0] == "NXDOMAIN" or reply == ("NOERROR", bytes(4)))


class World:
    """The servers behind the emulated network: the forwarding engines' upstream for the whole
    run, and a delegation hierarchy while recursion scenarios run."""

    def __init__(self, authority: Path, data: fixtures.Fixtures, cpus: list[int], logs: Path,
                 network: sandbox.Network):
        self.authority = authority
        self.data = data
        self.cpus = cpus
        self.logs = logs
        self.network = network
        self.hierarchy: str | None = None
        self.processes: dict[str, subprocess.Popen] = {}
        self.start("upstream", data.upstream(),
                   (sandbox.UPSTREAM, f"ns.{fixtures.ZONE}", QTYPE_A))

    def start(self, name: str, config: Path, check: tuple[str, str, int]) -> None:
        with (self.logs / f"{name}.log").open("ab") as log, self.network.world_side():
            process = subprocess.Popen(
                ["taskset", "-c", cpu_list(self.cpus), str(self.authority), "--config",
                 str(config), "--no-web", "--no-supervisor"],
                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        self.processes[name] = process
        wait(lambda: answered(measure.probe(*check)), process, READY_SECONDS)

    def require(self, hierarchy: str | None) -> None:
        """Serves the hierarchy a scenario needs: "plain", "dnssec", or none."""
        if hierarchy == self.hierarchy:
            return
        for name in ("root", "tld", "leaf"):
            if name in self.processes:
                stop(self.processes.pop(name))
        self.hierarchy = hierarchy
        if hierarchy:
            directory = self.data.hierarchy(hierarchy == "dnssec")
            for name, check in (("root", (sandbox.ROOT, ".", QTYPE_SOA)),
                                ("tld", (sandbox.TLD, "test", QTYPE_SOA)),
                                ("leaf", (sandbox.LEAF, "a00.z0000.test", QTYPE_A))):
                self.start(name, directory / f"authority-{name}.toml", check)

    def pids(self) -> list[int]:
        return [process.pid for process in self.processes.values()]

    def close(self) -> None:
        for process in self.processes.values():
            stop(process)


class QuietFiles(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_) -> None:
        pass


@dataclass
class Context:
    work: Path
    data: fixtures.Fixtures
    cert: tuple[Path, Path, Path]
    lists_url: str
    world: World
    network: sandbox.Network
    cpus: Cpus
    dnsload: Path


@functools.cache
def count_lines(path: Path) -> int:
    with path.open("rb") as listed:
        return sum(1 for _ in listed)


def queries(ctx: Context, scenario: Scenario, setup: engines.Setup) -> Path:
    if scenario.queries == "hot":
        return ctx.data.hot()
    if scenario.queries == "unique":
        return ctx.data.unique()
    if scenario.queries == "blocked":
        assert setup.blocklist is not None
        return setup.blocklist / "queries.txt"
    if scenario.queries == "mix":
        return ctx.data.mix(MIX, scenario.rules, "measure", MIX_MEASURE)
    assert setup.hierarchy is not None
    return setup.hierarchy / "queries-recurse.txt"


def readiness(scenario: Scenario, setup: engines.Setup):
    """A question only a fully started engine answers as expected, and the expected answer."""
    if setup.blocklist:
        return (setup.blocklist / "queries.txt").read_text().split(maxsplit=1)[0], blocked
    if scenario.role == "forward":
        return f"ready.miss.{fixtures.ZONE}", answered
    return "ns-leaf.test", answered


def generate(ctx: Context, load: measure.Load, port: int, process: subprocess.Popen, cores: int):
    if load.rate:
        threads = math.ceil(load.outstanding / IDS_PER_THREAD)
    elif load.transport == "udp":
        threads = min(len(ctx.cpus.generator), THREADS_PER_CORE * cores)
    else:
        threads = len(ctx.cpus.generator)
    return measure.run(load, port, cpu_list(ctx.cpus.generator), threads, ctx.dnsload,
                       process.pid, ctx.world.pids())


def leg(ctx: Context, engine: engines.Engine, scenario: Scenario, transport: str, cores: int,
        rate: int | None, record: dict) -> None:
    """Starts the engine afresh, waits until it answers, and measures; what fails is recorded in
    `record`, and the run goes on."""
    work = ctx.work / "run" / engine.label
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    cert, key, pfx = ctx.cert
    blocklist = ctx.data.blocklist(scenario.rules) if scenario.rules else None
    setup = engines.Setup(
        role=scenario.role, cores=cores, cert=cert, key=key, pfx=pfx, blocklist=blocklist,
        lists_url=f"{ctx.lists_url}/{blocklist.name}" if blocklist else "",
        hierarchy=(ctx.data.hierarchy(scenario.role == "validate")
                   if scenario.role != "forward" else None),
        transport=transport, upstream=scenario.upstream, defaults=scenario.defaults)
    process = None
    try:
        # Only the measured load crosses the scenario's network. Under its delay, an engine slow
        # to warm would stop at the warm pass's time limit and be measured with a colder cache
        # than the others.
        ctx.network.condition(0, 0)
        environment = {**os.environ, **engine.environment(work, setup)}
        argv = engine.launch(work, setup)
        with (work / "engine.log").open("wb") as log:
            started = time.monotonic()
            process = subprocess.Popen(
                ["taskset", "-c", cpu_list(ctx.cpus.server[:cores]), *argv], cwd=work,
                env=environment, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        engine.configure(work, setup)
        name, expected = readiness(scenario, setup)
        wait(lambda: expected(measure.probe("127.0.0.1", name, QTYPE_A)), process, READY_SECONDS)
        record["ready_seconds"] = time.monotonic() - started
        record["start_rss_kib"] = measure.memory_kib(measure.process_tree(process.pid))[0]
        if scenario.resting:
            record["rest_bytes"] = measure.rest_bytes(
                scenario.resting, process.pid, queries(ctx, scenario, setup), transport,
                PORTS[transport], cpu_list(ctx.cpus.generator), ctx.dnsload)
            return
        if rate == 0:
            time.sleep(IDLE_SECONDS)
            record["rss_kib"], record["peak_kib"] = measure.memory_kib(
                measure.process_tree(process.pid))
            return
        if scenario.warm:
            warm = (ctx.data.hot() if scenario.warm == "hot"
                    else ctx.data.mix(MIX, scenario.rules, "warm", MIX_WARM))
            warmed = generate(ctx, measure.Load(warm, "udp", None, WARM_SECONDS, CLOSED_LOOP,
                                                once=True), engines.PORT, process, cores)
            record |= {"warm_seconds": warmed.run_seconds, "warm_lost": warmed.lost,
                       "warm_whole": warmed.sent == count_lines(warm)}
        ctx.network.condition(scenario.rtt_ms, scenario.loss)
        dropped = ctx.network.dropped()
        overflowed = ctx.network.overflowed()
        load = measure.Load(
            queries(ctx, scenario, setup), transport, rate,
            seconds=SECONDS if rate is None else max(SECONDS, SAMPLES / rate),
            outstanding=CLOSED_LOOP if rate is None else rate * TIMEOUT,
            once=scenario.queries in ("unique", "hierarchy"),
            per_connection=scenario.per_connection)
        record |= asdict(generate(ctx, load, PORTS[transport], process, cores))
        record["netem_dropped"] = ctx.network.dropped() - dropped
        record["engines_overflowed"], record["world_overflowed"] = (
            after - before for after, before in zip(ctx.network.overflowed(), overflowed))
    except Exception as error:
        log = work / "engine.log"
        lines = log.read_text(errors="replace").splitlines() if log.exists() else []
        record["error"] = " | ".join([f"{type(error).__name__}: {error}", *lines[-5:]])
    finally:
        if process:
            stop(process)


def legs(scenario: Scenario, engine: engines.Engine):
    for transport in scenario.transports:
        if engine.supports(scenario.role, transport, scenario.upstream):
            for cores in scenario.cores:
                for rate in scenario.rates:
                    yield transport, cores, rate


def key(record: dict) -> tuple:
    return tuple(record[field] for field in
                 ("round", "scenario", "engine", "transport", "cores", "rate"))


def parse_engine(spec: str) -> engines.Engine:
    name, _, path = spec.partition("=")
    kind, _, label = name.partition("@")
    if kind not in engines.KINDS or not path:
        raise argparse.ArgumentTypeError(
            f"{spec!r}: expected KIND[@LABEL]=PATH, KIND one of {', '.join(engines.KINDS)}")
    return engines.KINDS[kind](label or kind, Path(path).resolve())


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=parse_engine, action="append", required=True,
                        help="KIND[@LABEL]=PATH; repeat for each engine, or for two builds of one")
    parser.add_argument("--authority", type=Path,
                        help="OnetDNS that serves the upstream zones (default: the first onetdns "
                             "engine)")
    parser.add_argument("--dnsload", type=Path, default=DNSLOAD,
                        help=f"the load generator of tools/dnsload (default: {DNSLOAD})")
    parser.add_argument("--dnssec-fixtures", type=Path,
                        help="the dnssec_bench_fixtures example, for the validate scenario")
    parser.add_argument("--root", type=Path,
                        help="directory of packages unpacked with dpkg -x, laid over /")
    parser.add_argument("--scenario", action="append", choices=[s.name for s in SCENARIOS],
                        help="run only these (default: all)")
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--work", type=Path, default=Path.home() / "onetdns-suite")
    parser.add_argument("--results", type=Path,
                        help="JSON lines to append to; legs already in it are skipped")
    parser.add_argument("--list", action="store_true", help="print the legs and exit")
    args = parser.parse_args()
    labels = [engine.label for engine in args.engine]
    if len(set(labels)) != len(labels):
        parser.error("two engines share a label; name them KIND@LABEL")
    if args.authority is None:
        onetdns = [engine for engine in args.engine if engine.kind == "onetdns"]
        if not onetdns:
            parser.error("--authority is needed when no onetdns engine runs")
        args.authority = onetdns[0].path
    args.dnsload = args.dnsload.resolve()
    if not args.list and not os.access(args.dnsload, os.X_OK):
        parser.error(f"no dnsload at {args.dnsload}; build tools/dnsload or pass --dnsload")
    args.scenarios = [s for s in SCENARIOS if not args.scenario or s.name in args.scenario]
    return args


def main() -> None:
    args = arguments()
    if args.list:
        total = 0
        for scenario in args.scenarios:
            for engine in args.engine:
                for transport, cores, rate in legs(scenario, engine):
                    total += 1
                    print(scenario.name, engine.label, transport, cores, rate)
        print(f"{total} legs a round, {total * args.rounds} in all")
        return
    sandbox.enter()
    _, limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))
    network = sandbox.Network()
    host = sandbox.host()
    args.work.mkdir(parents=True, exist_ok=True)
    if args.root:
        shutil.rmtree(args.work / "layers", ignore_errors=True)
        sandbox.install(args.root.resolve(), args.work / "layers")
    cpus = layout(max(cores for scenario in args.scenarios for cores in scenario.cores))
    os.sched_setaffinity(0, cpus.world)
    data = fixtures.Fixtures(args.work / "fixtures", Path(__file__).resolve().parent.parent,
                             args.authority, args.dnssec_fixtures, len(cpus.world))
    files = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 8080), functools.partial(QuietFiles, directory=str(data.root)))
    threading.Thread(target=files.serve_forever, daemon=True).start()
    (args.work / "logs").mkdir(exist_ok=True)
    # A copy, so that no engine shares cached code pages with the upstream.
    authority = Path(shutil.copy2(args.authority, args.work / "authority"))
    world = World(authority, data, cpus.world, args.work / "logs", network)
    ctx = Context(args.work, data, data.certificate(), "http://127.0.0.1:8080", world, network,
                  cpus, args.dnsload)
    results = args.results or args.work / "results" / f"{datetime.now():%Y%m%d-%H%M%S}.jsonl"
    results.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if results.exists():
        done = {key(record) for record in map(json.loads, results.read_text().splitlines())
                if "error" not in record}
    try:
        for round_ in range(args.rounds):
            order = args.engine[round_ % len(args.engine):] + args.engine[:round_ % len(args.engine)]
            for scenario in args.scenarios:
                for engine in order:
                    for transport, cores, rate in legs(scenario, engine):
                        record = {"round": round_, "scenario": scenario.name,
                                  "engine": engine.label, "kind": engine.kind,
                                  "transport": transport, "cores": cores, "rate": rate}
                        if key(record) in done:
                            continue
                        # A forwarding leg leaves a running hierarchy idle rather than restart it
                        # for the next recursion leg.
                        world.require(HIERARCHY.get(scenario.role, world.hierarchy))
                        record |= {"rtt_ms": scenario.rtt_ms, "loss": scenario.loss,
                                   "upstream": scenario.upstream,
                                   "rules": scenario.rules, "defaults": scenario.defaults,
                                   "expect": sorted(scenario.expect),
                                   "world_cpus": len(cpus.world), **host,
                                   "time": datetime.now(timezone.utc).isoformat(timespec="seconds")}
                        leg(ctx, engine, scenario, transport, cores, rate, record)
                        with results.open("a") as out:
                            out.write(json.dumps(record) + "\n")
                        print(summary(record), flush=True)
    finally:
        world.close()
        files.shutdown()


def summary(record: dict) -> str:
    what = (f"[{record['round']}] {record['scenario']} {record['engine']} {record['transport']} "
            f"{record['cores']}c {record['rate'] or ('idle' if record['rate'] == 0 else 'max')}")
    if "error" in record:
        return f"{what}: FAILED {record['error'][:300]}"
    if "rest_bytes" in record:
        return f"{what}: {record['rest_bytes']:.0f} bytes a connection"
    if record["rate"] == 0:
        return f"{what}: rss={record['rss_kib'] >> 10}MiB ready={record['ready_seconds']:.1f}s"
    p99 = record["percentiles_ms"].get("p99", 0)
    return (f"{what}: qps={record['qps']:.0f} p99={p99:.2f}ms "
            f"cpu={record['cpu_seconds'] * 1e6 / max(record['completed'], 1):.1f}us/q "
            f"rcodes={record['rcodes']}")


if __name__ == "__main__":
    main()
