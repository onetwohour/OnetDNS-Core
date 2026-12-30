#!/usr/bin/env python3
"""The suite's report as Markdown: where and how often the legs were measured, then a section per
path with each engine's median over the rounds in every leg, the range of the figure the leg is
about, and how it compares with a base engine."""

from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict
from pathlib import Path

from scenarios import SCENARIOS

# A difference is called only with this many rounds on each side: four against four separate by
# chance in 2 of 70 orderings.
ROUNDS = 4
# A closed-loop leg whose server used less of its cores than this was held back by a wait, its
# own or the load generator's, not by its CPU; one whose upstream servers used this much of theirs
# may have been held back by them.
BUSY = 0.9
# Answers outside the expected rcodes, and lost queries, are noted above this share.
NOTED = 0.001
# /proc counts CPU time in 10 ms ticks, so less than this is not precise to 2% and its CPU time a
# query is left out.
PRECISE_CPU_SECONDS = 0.5
KEY = ("round", "scenario", "engine", "transport", "cores", "rate")
TRANSPORTS = ("udp", "tcp", "dot", "doh", "doq", "doh3")
ORDER = {scenario.name: index for index, scenario in enumerate(SCENARIOS)}
SECTION = {scenario.name: scenario.section for scenario in SCENARIOS}
RESTING = {scenario.name for scenario in SCENARIOS if scenario.resting}
OTHER = "그 밖의 구간"

def ms(value: float) -> str:
    return f"{value:,.0f}" if value >= 100 else f"{value:.3g}"


WHOLE, TENTHS, PERCENT = "{:,.0f}".format, "{:.1f}".format, "{:.0%}".format
COLUMNS = {
    "max": [("qps", "qps", WHOLE), ("cpu", "CPU µs/질의", TENTHS), ("use", "CPU 사용", PERCENT),
            ("p50", "p50 ms", ms), ("p99", "p99 ms", ms),
            ("upstream", "upstream µs/질의", TENTHS), ("rss", "RSS MiB", WHOLE)],
    "rate": [("p50", "p50 ms", ms), ("p99", "p99 ms", ms), ("p99.9", "p99.9 ms", ms),
             ("cpu", "CPU µs/질의", TENTHS), ("upstream", "upstream µs/질의", TENTHS),
             ("rss", "RSS MiB", WHOLE)],
    "idle": [("rss", "RSS MiB", TENTHS), ("peak", "최대 RSS MiB", TENTHS),
             ("ready", "준비 s", "{:.2f}".format)],
    "rest": [("each", "바이트/연결", WHOLE)],
}
KINDS = (("max", "최대 부하"), ("rate", "고정 부하"), ("idle", "부하 없음"), ("rest", "쉬는 연결"))
# The figure a leg of each kind is about, and whether more of it is better.
MAIN = {"max": ("qps", True), "rate": ("p99", False), "idle": ("rss", False),
        "rest": ("each", False)}
LEGEND = ("- †: 엔진의 CPU가 남았다. CPU가 아닌 기다림(엔진의 upstream 대기나 부하 발생기의 한계)이 "
          "처리량을 정했다.",
          "- ‡: upstream 서버가 CPU를 거의 다 썼다. upstream이 처리량을 정했을 수 있다.",
          f"- ≠: 두 엔진 모두 {ROUNDS}라운드 이상이고, 한 엔진의 모든 라운드가 다른 엔진의 모든 "
          "라운드보다 나았다.")
RATIOS = (("wrong", "기대 밖 응답 코드"), ("lost", "잃은 질의"), ("unmatched", "맞지 않는 응답"))


def load(paths: list[Path]) -> list[dict]:
    """Every leg's latest record; a leg run again after a failure replaces the failure."""
    latest = {}
    for path in paths:
        for line in path.read_text().splitlines():
            record = json.loads(line)
            latest[tuple(record[field] for field in KEY)] = record
    return list(latest.values())


def figures(record: dict) -> dict:
    if "rest_bytes" in record:
        return {"each": record["rest_bytes"]}
    if record["rate"] == 0:
        return {"rss": record["rss_kib"] / 1024, "peak": record["peak_kib"] / 1024,
                "ready": record["ready_seconds"]}
    completed = max(record["completed"], 1)
    wrong = sum(count for code, count in record["rcodes"].items() if code not in record["expect"])
    shown = {
        "qps": record["qps"],
        "p50": record["percentiles_ms"].get("p50", 0.0),
        "p99": record["percentiles_ms"].get("p99", 0.0),
        "p99.9": record["percentiles_ms"].get("p99.9", 0.0),
        "use": record["cpu_seconds"] / (record["run_seconds"] * record["cores"]),
        "upstream use": (record["upstream_cpu_seconds"]
                         / (record["run_seconds"] * record["world_cpus"])),
        "rss": record["rss_kib"] / 1024,
        "wrong": wrong / completed,
        "lost": record["lost"] / max(record["sent"], 1),
        "unmatched": record["unmatched"] / completed,
    }
    for key, seconds in (("cpu", record["cpu_seconds"]),
                         ("upstream", record["upstream_cpu_seconds"])):
        if seconds >= PRECISE_CPU_SECONDS:
            shown[key] = seconds * 1e6 / completed
    return shown


def kind(record: dict) -> str:
    if record["scenario"] in RESTING:
        return "rest"
    return "max" if record["rate"] is None else "idle" if record["rate"] == 0 else "rate"


def leg_label(leg: tuple) -> str:
    scenario, transport, cores, rate = leg
    offered = f" · {rate:,} qps" if rate else ""
    return f"{scenario} · {transport} · {cores}코어{offered}"


def leg_order(leg: tuple) -> tuple:
    scenario, transport, cores, rate = leg
    return (ORDER.get(scenario, len(ORDER)), scenario,
            TRANSPORTS.index(transport) if transport in TRANSPORTS else len(TRANSPORTS),
            cores, rate or 0)


def summary(records: list[dict], name: str) -> tuple[dict, tuple] | None:
    """The median of every figure over the rounds, and the range and count of `name`."""
    good = [figures(record) for record in records if "error" not in record]
    if not good:
        return None
    median = {key: statistics.median(f[key] for f in good if key in f)
              for key in {key for f in good for key in f}}
    values = [f[name] for f in good]
    return median, (min(values), max(values), len(values))


def notes(records: list[dict], median: dict | None) -> list[str]:
    noted = []
    failed = [record["error"] for record in records if "error" in record]
    if failed:
        noted.append(f"실패 {len(failed)}/{len(records)}: {failed[0][:120]}")
    cold = sum(1 for record in records if record.get("warm_whole") is False)
    if cold:
        noted.append(f"예열이 목록을 다 보내지 못함 {cold}/{len(records)}")
    # netem's own losses are counted with these, so only a lossless network tells them apart.
    overflowed = sum(record.get("netem_dropped", 0) for record in records if not record["loss"])
    if overflowed:
        noted.append(f"netem 큐 넘침 {overflowed:,}개")
    for key, side in (("engines_overflowed", "엔진 쪽"), ("world_overflowed", "upstream 쪽")):
        overflowed = sum(record.get(key, 0) for record in records)
        if overflowed:
            noted.append(f"{side} UDP 수신 버퍼 넘침 {overflowed:,}개")
    for key, label in RATIOS:
        if median and median.get(key, 0) > NOTED:
            noted.append(f"{label} {median[key]:.2%}")
    return noted


def compare(value: float, spread: tuple, base: float, base_spread: tuple) -> str:
    """The change from the base, and ≠ when every round of one beat every round of the other."""
    change = f"{value / base - 1:+.0%}" if base else "–"
    separate = (spread[2] >= ROUNDS and base_spread[2] >= ROUNDS
                and (spread[0] > base_spread[1] or spread[1] < base_spread[0]))
    return change + (" ≠" if separate else "")


def table(kind_key: str, legs: dict[tuple, dict[str, list[dict]]], base: str | None) -> list[str]:
    """A row per engine in every leg; the engines of a leg are ranked by the figure it is about."""
    columns = COLUMNS[kind_key]
    comparing = base is not None and len({e for runs in legs.values() for e in runs}) > 1
    head = ["구간", "엔진", *(label for _, label, _ in columns), "라운드"]
    head += [f"{base} 대비"] * comparing + ["비고"]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for leg in sorted(legs, key=leg_order):
        runs = legs[leg]
        name, more_is_better = MAIN[kind_key]
        summaries = {engine: summary(records, name) for engine, records in runs.items()}
        ranked = sorted((engine for engine in runs if summaries[engine]),
                        key=lambda engine: summaries[engine][0][name], reverse=more_is_better)
        ranked += [engine for engine in runs if not summaries[engine]]
        for position, engine in enumerate(ranked):
            measured = summaries[engine]
            cells = [leg_label(leg) if position == 0 else "", engine]
            if measured is None:
                cells += ["–"] * len(columns) + ["0"] + [""] * comparing
            else:
                median, spread = measured
                for key, _, shown in columns:
                    if key not in median:
                        cells.append("–")
                        continue
                    cell = shown(median[key])
                    if key == name and spread[2] > 1:
                        cell += f" ({shown(spread[0])}–{shown(spread[1])})"
                    if key == "qps" and median["use"] < BUSY:
                        cell += " †"
                    if key == "qps" and median["upstream use"] >= BUSY:
                        cell += " ‡"
                    cells.append(cell)
                cells.append(str(spread[2]))
                if comparing:
                    reference = summaries.get(base)
                    cells.append(compare(median[name], spread, reference[0][name], reference[1])
                                 if reference and engine != base else "")
            noted = notes(runs[engine], measured[0] if measured else None)
            cells.append("; ".join(noted).replace("|", "\\|"))
            lines.append("| " + " | ".join(cells) + " |")
    return lines


def header(records: list[dict]) -> list[str]:
    """When, how often, and on what hosts the legs were measured, and what the marks mean."""
    engines = sorted({record["engine"] for record in records})
    rounds = len({record["round"] for record in records})
    times = sorted(record["time"] for record in records if "time" in record)
    lines = []
    if times:
        lines.append(f"- 측정: {times[0]} ~ {times[-1]}, {rounds}라운드, 엔진 {', '.join(engines)}")
    hosts = defaultdict(list)
    for record in records:
        if "cpu_model" in record:
            hosts[(record["cpu_model"], record["kernel"])].append(record["bind_us"])
    for (cpu, kernel), binds in hosts.items():
        lines.append(f"- 호스트: {cpu}, 커널 {kernel}, UDP 소켓 bind "
                     f"{min(binds):,.1f}–{max(binds):,.1f} µs")
    return [*lines, *LEGEND, ""]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, nargs="+")
    parser.add_argument("--base", help="engine label the others are compared with "
                                       "(default: the first onetdns engine)")
    args = parser.parse_args()
    records = load(args.results)
    base = args.base or next((r["engine"] for r in records if r["kind"] == "onetdns"), None)
    sections: dict[str, dict[str, dict[tuple, dict[str, list[dict]]]]] = defaultdict(
        lambda: defaultdict(lambda: defaultdict(lambda: defaultdict(list))))
    for record in records:
        leg = (record["scenario"], record["transport"], record["cores"], record["rate"])
        section = SECTION.get(record["scenario"], OTHER)
        sections[section][kind(record)][leg][record["engine"]].append(record)
    lines = header(records)
    for title in dict.fromkeys([*SECTION.values(), OTHER]):
        if title not in sections:
            continue
        lines += [f"### {title}", ""]
        for kind_key, kind_label in KINDS:
            if kind_key in sections[title]:
                lines += [f"#### {kind_label}", "",
                          *table(kind_key, sections[title][kind_key], base), ""]
    print("\n".join(lines))


if __name__ == "__main__":
    main()
