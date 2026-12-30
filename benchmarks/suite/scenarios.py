"""What the suite measures. Each scenario changes one condition from a neighbor, so a difference
between two of them has one cause; README.md gives each one's reason."""

from __future__ import annotations

from dataclasses import dataclass

from fixtures import Mix

# Offered loads: a home network, an office, and a busy shared resolver.
HOME, OFFICE, BUSY = 100, 1_000, 10_000
# NXDOMAIN for absent and blocked names, and NOERROR also for engines that answer a blocked name
# with 0.0.0.0. The upstream fails names outside its zone, so NOERROR for one proves the block.
ANSWERED = frozenset({"NOERROR", "NXDOMAIN"})
MIX = Mix()


@dataclass(frozen=True)
class Scenario:
    name: str
    section: str  # the report's section for the path this scenario measures
    role: str = "forward"  # forward, recurse, or validate (recursion with DNSSEC)
    queries: str = "hot"  # hot, unique, blocked, mix, or hierarchy
    warm: str | None = None  # hot or mix: asked once before the measured load
    transports: tuple[str, ...] = ("udp",)
    # A new connection for every query over anything but UDP.
    per_connection: bool = False
    cores: tuple[int, ...] = (1,)
    # Offered queries a second; None asks as fast as answers come back, 0 sends nothing.
    rates: tuple[int | None, ...] = (None,)
    # Connections that only rest, for what each of them costs in memory.
    resting: int = 0
    rtt_ms: float = 0.0  # round trip to the upstream servers
    loss: float = 0.0  # percent of upstream exchanges lost
    upstream: str = "udp"  # how forwarding engines ask the upstream: udp, dot, doh, doq, or doh3
    rules: int = 0  # blocklist size
    # The engine's own cache size, query log, and statistics instead of the shared settings.
    defaults: bool = False
    expect: frozenset[str] = frozenset({"NOERROR"})


CONNECTED = ("tcp", "dot", "doh", "doq", "doh3")

HIT, MISS, BLOCK, MIXED = "캐시 적중", "포워딩 캐시 미스", "차단", "현실형 혼합"
RECURSION, FOOTPRINT = "재귀와 DNSSEC 검증", "메모리와 시작 시간"

SCENARIOS = (
    Scenario("idle", FOOTPRINT, rates=(0,), defaults=True),
    Scenario("idle-list", FOOTPRINT, rates=(0,), rules=1_000_000, defaults=True),
    Scenario("rest", FOOTPRINT, transports=CONNECTED, rates=(0,), resting=1_000),
    Scenario("hit", HIT, warm="hot", cores=(1, 4)),
    Scenario("hit-latency", HIT, warm="hot", rates=(HOME, OFFICE, BUSY)),
    Scenario("hit-stream", HIT, warm="hot", transports=CONNECTED),
    Scenario("hit-newconn", HIT, warm="hot", transports=CONNECTED, per_connection=True),
    Scenario("miss", MISS, queries="unique", cores=(1, 4)),
    Scenario("miss-rtt", MISS, queries="unique", rates=(OFFICE, BUSY), rtt_ms=20),
    Scenario("miss-loss", MISS, queries="unique", rates=(OFFICE,), rtt_ms=20, loss=1),
    *(Scenario(f"miss-{upstream}", MISS, queries="unique", rates=(OFFICE, BUSY), rtt_ms=20,
               upstream=upstream) for upstream in ("dot", "doh", "doq", "doh3")),
    Scenario("block", BLOCK, queries="blocked", rules=100_000, expect=ANSWERED),
    Scenario("block-1m", BLOCK, queries="blocked", rules=1_000_000, expect=ANSWERED),
    Scenario("mix", MIXED, queries="mix", warm="mix", rates=(HOME, OFFICE, BUSY), rtt_ms=20,
             rules=100_000, expect=ANSWERED),
    # The upstream one hop away: a closed loop could keep only so many misses waiting on a far
    # one, and its rate would be that wait's, not the engine's.
    Scenario("mix-max", MIXED, queries="mix", warm="mix", cores=(1, 4), rules=100_000,
             expect=ANSWERED),
    Scenario("mix-defaults", MIXED, queries="mix", warm="mix", rates=(OFFICE,), rtt_ms=20,
             rules=100_000, defaults=True, expect=ANSWERED),
    Scenario("recurse", RECURSION, role="recurse", queries="hierarchy", rates=(None, OFFICE)),
    Scenario("recurse-rtt", RECURSION, role="recurse", queries="hierarchy", rates=(OFFICE,),
             rtt_ms=20),
    Scenario("validate", RECURSION, role="validate", queries="hierarchy", rates=(None, OFFICE)),
)
