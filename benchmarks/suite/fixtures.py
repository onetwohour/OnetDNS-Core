"""Data the scenarios share, made once under the work directory: the upstream zone and its
server's configuration, the query lists, the blocklists in each engine's format, the delegation
hierarchies for recursion, and a TLS certificate."""

from __future__ import annotations

import bisect
import hashlib
import itertools
import os
import random
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from sandbox import LEAF, NETWORK, ROOT, TLD, UPSTREAM

ZONE = "bench.test"
# Names the realistic mix draws from: far more than a default cache holds, so its tail misses.
UNIVERSE = 1_000_000
# Absent names, the source of the mix's NXDOMAIN share.
ABSENT = 100_000
# The most popular names, which the hit scenarios ask: few enough for every default cache.
HOT = 10_000
# Names a miss scenario asks once each: 20 seconds at 100k queries a second.
UNIQUE = 2_000_000
# Zones in each delegation hierarchy and names in each: 200,000 names keep a recursion leg cold.
# The signed leaf's config lists every zone, so the zone count keeps it under OnetDNS's 1 MiB
# config limit.
ZONES = 2_000
NAMES_PER_ZONE = 100
SEED = 20261209


@dataclass(frozen=True)
class Mix:
    """A realistic query stream; README.md gives the source of each share."""

    # Name popularity follows Zipf with this exponent.
    zipf: float = 0.91
    blocked: float = 0.15
    absent: float = 0.135
    # Of the queries for present names: A, AAAA, and HTTPS.
    types: tuple[float, float, float] = (0.53, 0.26, 0.21)

    @property
    def tag(self) -> str:
        return f"z{self.zipf:g}-b{self.blocked:g}-n{self.absent:g}"


def universe_name(rank: int) -> str:
    """Every name has A, one in two AAAA, one in five HTTPS, so the mix also meets NODATA."""
    kind = "a" + ("6" if rank % 2 == 0 else "") + ("h" if rank % 5 == 0 else "")
    return f"n{rank:07d}.{kind}.{ZONE}"


def write_zone(path: Path) -> None:
    """Wildcards answer every name, so the zone stays a few lines however many names exist."""
    lines = [
        "$TTL 300",
        f"{ZONE}. IN SOA ns.{ZONE}. host.{ZONE}. 1 3600 600 86400 300",
        f"{ZONE}. IN NS ns.{ZONE}.",
        f"ns.{ZONE}. IN A {UPSTREAM}",
        f"*.miss.{ZONE}. IN A 192.0.2.1",
    ]
    for kind in ("a", "a6", "ah", "a6h"):
        owner = f"*.{kind}.{ZONE}."
        lines.append(f"{owner} IN A 192.0.2.1")
        if "6" in kind:
            lines.append(f"{owner} IN AAAA 2001:db8::1")
        if "h" in kind:
            lines.append(f"{owner} IN HTTPS 1 . alpn=h2,h3")
    path.write_text("\n".join(lines) + "\n")


def zipf(n: int, exponent: float, rng: random.Random):
    """Draws ranks 0..n-1, rank r with weight 1/(r+1)^exponent."""
    cumulative = list(itertools.accumulate((rank + 1) ** -exponent for rank in range(n)))
    total = cumulative[-1]
    return lambda: bisect.bisect_left(cumulative, rng.random() * total)


def write_mix(path: Path, mix: Mix, blocked: list[str], count: int, seed: int) -> None:
    rng = random.Random(seed)
    present, absent, ads = (zipf(UNIVERSE, mix.zipf, rng), zipf(ABSENT, mix.zipf, rng),
                            zipf(len(blocked), mix.zipf, rng))
    a_share, aaaa_share = mix.types[0], mix.types[0] + mix.types[1]
    with path.open("w") as out:
        for _ in range(count):
            kind = rng.random()
            if kind < mix.blocked:
                name = blocked[ads()]
            elif kind < mix.blocked + mix.absent:
                name = f"x{absent():06d}.{ZONE}"
            else:
                name = universe_name(present())
            qtype = rng.random()
            qtype = "A" if qtype < a_share else "AAAA" if qtype < aaaa_share else "HTTPS"
            out.write(f"{name} {qtype}\n")


def write_blocklists(directory: Path, names: list[str]) -> None:
    """The same names in each format the engines read; every entry blocks the name and its
    subdomains."""
    (directory / "domains.txt").write_text("".join(f"{name}\n" for name in names))
    (directory / "hosts.txt").write_text(
        "".join(f"0.0.0.0 {name}\n:: {name}\n" for name in names))
    (directory / "dnsmasq.conf").write_text("".join(f"address=/{name}/\n" for name in names))
    with (directory / "rpz.zone").open("w") as out:
        out.write("$ORIGIN rpz.local.\n$TTL 300\n")
        out.write("@ IN SOA localhost. root.localhost. 1 3600 600 86400 300\n@ IN NS localhost.\n")
        for name in names:
            out.write(f"{name} CNAME .\n*.{name} CNAME .\n")


class Fixtures:
    """Each piece is made the first time a scenario asks for it. A marker beside it records what
    it was made for and by, such as its servers' addresses and the script that made it, once it is
    complete, so an interrupted run, or one for something else, makes it again."""

    def __init__(self, root: Path, source: Path, onetdns: Path, dnssec_tool: Path | None,
                 workers: int):
        self.root = root
        self.source = source
        self.onetdns = onetdns
        self.dnssec_tool = dnssec_tool
        # Each world server runs this many, one for each CPU the world has.
        self.workers = workers
        root.mkdir(parents=True, exist_ok=True)

    def _made(self, path: Path, make, made_for: str = "") -> Path:
        done = path.with_name(path.name + ".done")
        if not done.exists() or done.read_text() != made_for:
            if path.is_dir():
                shutil.rmtree(path)
            path.unlink(missing_ok=True)
            make(path)
            done.write_text(made_for)
        return path

    def zone(self) -> Path:
        return self._made(self.root / "bench.test.zone", write_zone, UPSTREAM)

    def upstream(self) -> Path:
        """The authority the forwarding engines ask, on the standard port of every transport."""
        path = self.root / "upstream.toml"
        cert, key, _ = self.certificate()
        path.write_text(
            'mode = "personal"\nbackend = "forward"\n'
            f'listen = ["{UPSTREAM}:53"]\nworkers = {self.workers}\n'
            f'listen_dot = ["{UPSTREAM}:853"]\nlisten_doq = ["{UPSTREAM}:853"]\n'
            f'listen_doh = ["{UPSTREAM}:443"]\nlisten_doh3 = ["{UPSTREAM}:443"]\n'
            f'tls_cert = "{cert}"\ntls_key = "{key}"\n'
            f'acl_allow = ["{NETWORK}"]\n'
            'cache_enabled = false\nquerylog = false\nquerylog_dir = ""\nrelease_check = false\n'
            'log_level = "warn"\n'
            f'zones = [ {{ origin = "{ZONE}", file = "{self.zone()}" }} ]\n')
        return path

    def hot(self) -> Path:
        return self._made(self.root / "hot.txt", lambda path: path.write_text(
            "".join(f"{universe_name(rank)} A\n" for rank in range(HOT))))

    def unique(self) -> Path:
        return self._made(self.root / "unique.txt", lambda path: path.write_text(
            "".join(f"u{n:09d}.miss.{ZONE} A\n" for n in range(UNIQUE))))

    def blocklist(self, rules: int) -> Path:
        """A directory with the list in every format, modeled on real lists
        (dns-filter/gen-realistic-fixture.sh), and `queries.txt` of listed names."""

        def make(directory: Path) -> None:
            subprocess.run(
                ["sh", str(self.source / "dns-filter" / "gen-realistic-fixture.sh"),
                 str(directory), str(rules), "20000"],
                check=True, stdout=subprocess.DEVNULL)
            (directory / "blocklist.txt").rename(directory / "adblock.txt")
            (directory / "blocked-queries.txt").rename(directory / "queries.txt")
            names = [rule[2:-1] for rule in (directory / "adblock.txt").read_text().split()]
            write_blocklists(directory, names)

        return self._made(self.root / f"blocklist-{rules}", make)

    def mix(self, mix: Mix, rules: int, part: str, count: int) -> Path:
        """`part` "warm" and "measure" are drawn from the same distribution with other seeds."""
        seed = SEED + (part == "measure")

        def make(path: Path) -> None:
            blocked = (self.blocklist(rules) / "domains.txt").read_text().split()
            write_mix(path, mix, blocked, count, seed)

        return self._made(self.root / f"mix-{mix.tag}-{rules}-{part}.txt", make)

    def hierarchy(self, dnssec: bool) -> Path:
        """Root, TLD, and leaf zones, each served by its own process (dns-recurse/README.md)."""

        script = self.source / "dns-recurse" / "generate-delegation.sh"

        def make(directory: Path) -> None:
            argv = ["sh", str(script), str(directory), str(ZONES), str(NAMES_PER_ZONE)]
            if dnssec:
                if self.dnssec_tool is None:
                    raise SystemExit("the DNSSEC scenarios need --dnssec-fixtures")
                argv += [str(directory / "keys"), str(self.dnssec_tool)]
            subprocess.run(argv, check=True, stdout=subprocess.DEVNULL,
                           env={**os.environ, "ROOT_ADDR": ROOT, "TLD_ADDR": TLD,
                                "LEAF_ADDR": LEAF, "ALLOW_NET": NETWORK,
                                "WORKERS": str(self.workers)})

        made_by = hashlib.sha256(script.read_bytes()).hexdigest()
        return self._made(self.root / ("hierarchy-dnssec" if dnssec else "hierarchy"), make,
                          f"{ROOT} {TLD} {LEAF} {NETWORK} {self.workers} {made_by}")

    def certificate(self) -> tuple[Path, Path, Path]:
        """PEM certificate and key, and the two in PKCS #12 for engines that read only that."""
        cert, key, pfx = self.root / "tls.crt", self.root / "tls.key", self.root / "tls.pfx"

        def make(_: Path) -> None:
            subprocess.run([str(self.onetdns), "--cli", "cert", "--host", ZONE,
                            "--cert-out", str(cert), "--key-out", str(key)],
                           check=True, stdout=subprocess.DEVNULL)
            subprocess.run(["openssl", "pkcs12", "-export", "-in", str(cert), "-inkey", str(key),
                            "-out", str(pfx), "-passout", "pass:"], check=True)

        self._made(pfx, make)
        return cert, key, pfx
