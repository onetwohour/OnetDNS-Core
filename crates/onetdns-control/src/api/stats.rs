use std::fmt::{self, Write};

use onetdns_core::{json, unix_now, Transport};

use super::AppState;
use crate::metrics::{GraphRange, Totals};

const RECENT: usize = 2_000;

fn write_metrics(st: &AppState, out: &mut dyn Write) -> fmt::Result {
    let m = st.stats.metrics.snapshot();
    let by_transport = json::object(Transport::ALL, |transport, out| {
        let count = m.by_transport[transport.index()];
        write!(out, "{}:{count}", json::escape(transport.name()))
    });
    write!(
        out,
        "\"metrics\":{{\"total\":{},\"resolved\":{},\"blocked\":{},\"rewritten\":{},\"denied\":{},\"refused\":{},\"throttled\":{},\"servfail\":{},\"by_transport\":{by_transport},\"avg_latency_ms\":{},\"cache_hit_pct\":{},\"dropped_log_events\":{},\"dropped_stat_events\":{},\"dropped_stream_events\":{},\"dropped_store_events\":{},\"persist_failures\":{}}}",
        m.total, m.resolved, m.blocked, m.rewritten, m.denied, m.refused, m.throttled, m.servfail,
        average(m.avg_latency_ms()), average(m.cache_hit_pct()), m.dropped_log_events, m.dropped_stat_events, m.dropped_stream_events, m.dropped_store_events, m.persist_failures
    )
}

fn average(value: Option<f64>) -> impl fmt::Display {
    json::nullable(value.map(Thousandths))
}

struct Thousandths(f64);

impl fmt::Display for Thousandths {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{:.3}", self.0)
    }
}

fn write_recent(st: &AppState, out: &mut dyn Write) -> fmt::Result {
    let recent = st.stats.copy_recent(RECENT);
    let events = json::array(recent.events(), |event, out| {
        write!(out, "{}", event.json())
    });
    write!(out, "\"recent\":{events}")
}

pub(super) fn stats_json(st: &AppState, out: &mut dyn Write) -> fmt::Result {
    out.write_char('{')?;
    write_metrics(st, out)?;
    out.write_char(',')?;
    write_recent(st, out)?;
    out.write_char('}')
}

pub(super) fn metrics_json(st: &AppState, out: &mut dyn Write) -> fmt::Result {
    out.write_char('{')?;
    write_metrics(st, out)?;
    out.write_char('}')
}

pub(super) fn recent_json(st: &AppState, out: &mut dyn Write) -> fmt::Result {
    out.write_char('{')?;
    write_recent(st, out)?;
    out.write_char('}')
}

pub(super) fn stats_history_json(
    st: &AppState,
    range: GraphRange,
    out: &mut dyn Write,
) -> fmt::Result {
    let now_sec = unix_now();
    let points = st.stats.metrics.history(range, now_sec);
    let points = json::array(&points, |point, out| {
        write!(
            out,
            "{{\"ts_ms\":{},\"queries\":{},\"blocked\":{},\"avg_latency_ms\":{},\"cache_hit_pct\":{}}}",
            point.ts_ms,
            point.queries,
            point.blocked,
            average(point.avg_latency_ms),
            average(point.cache_hit_pct)
        )
    });
    write!(
        out,
        "{{\"range_secs\":{},\"bucket_secs\":{},\"now_ms\":{},\"points\":{points}}}",
        range.secs,
        range.bin_secs,
        now_sec * 1_000
    )
}

pub(super) fn top_json(st: &AppState, out: &mut dyn Write) -> fmt::Result {
    let top = st.stats.top(20);
    let lists = [
        ("domains", &top.domains),
        ("blocked", &top.blocked),
        ("clients", &top.clients),
    ];
    let lists = json::object(lists, |(key, counts), out| {
        let counts = json::array(counts, |(name, count), out| {
            write!(out, "[{},{count}]", json::escape(name))
        });
        write!(out, "\"{key}\":{counts}")
    });
    write!(out, "{lists}")
}

fn counters(m: &Totals) -> [(&'static str, &'static str, u64); 19] {
    let supervisor_restarts = std::env::var("ONETDNS_SUPERVISOR_RESTARTS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    [
        ("onetdns_queries_total", "Total queries", m.total),
        (
            "onetdns_resolved_total",
            "Resolved responses; rewritten ones count in onetdns_rewritten_total",
            m.resolved,
        ),
        ("onetdns_blocked_total", "Blocked DNS responses", m.blocked),
        ("onetdns_rewritten_total", "Rewritten responses", m.rewritten),
        (
            "onetdns_denied_total",
            "Requests refused by access control rules",
            m.denied,
        ),
        (
            "onetdns_refused_total",
            "Requests answered with REFUSED",
            m.refused,
        ),
        (
            "onetdns_throttled_total",
            "Requests rejected by rate limiting",
            m.throttled,
        ),
        (
            "onetdns_servfail_total",
            "Server failure (SERVFAIL) responses",
            m.servfail,
        ),
        ("onetdns_cache_hits_total", "Response cache hits", m.cache_hits),
        (
            "onetdns_cache_lookups_total",
            "Response cache lookups",
            m.cache_lookups,
        ),
        (
            "onetdns_query_latency_microseconds_total",
            "Total processing time. Divide by the count for the average",
            m.latency_sum_us,
        ),
        (
            "onetdns_query_latency_measured_total",
            "Queries with measured processing time",
            m.latency_count,
        ),
        (
            "onetdns_dropped_log_events_total",
            "Query log records dropped because collection slots were full, with their top-list counts. Total query counts are unaffected",
            m.dropped_log_events,
        ),
        (
            "onetdns_dropped_stat_events_total",
            "Unlogged queries that lost top-list attribution because collection slots were full. Total query counts are unaffected",
            m.dropped_stat_events,
        ),
        (
            "onetdns_dropped_stream_events_total",
            "Live query log subscribers closed because they fell behind",
            m.dropped_stream_events,
        ),
        (
            "onetdns_dropped_store_events_total",
            "Query log records dropped before they could be saved to disk",
            m.dropped_store_events,
        ),
        (
            "onetdns_persist_failures_total",
            "Failures saving stats or the query log",
            m.persist_failures,
        ),
        (
            "onetdns_request_panics_total",
            "Request handling faults isolated and recovered",
            onetdns_core::isolation::request_panic_count(),
        ),
        (
            "onetdns_supervisor_restarts_total",
            "DNS worker processes restarted by the supervisor",
            supervisor_restarts,
        ),
    ]
}

pub(super) fn metrics_text(st: &AppState, out: &mut dyn Write) -> fmt::Result {
    let m = st.stats.metrics.snapshot();
    for (name, help, count) in counters(&m) {
        write!(
            out,
            "# TYPE {name} counter\n# HELP {name} {help}\n{name} {count}\n"
        )?;
    }
    out.write_str("# TYPE onetdns_queries_by_transport counter\n")?;
    for transport in Transport::ALL {
        let (name, count) = (transport.name(), m.by_transport[transport.index()]);
        writeln!(
            out,
            "onetdns_queries_by_transport{{transport=\"{name}\"}} {count}"
        )?;
    }
    (st.controls.metrics_extra)(out)
}

#[cfg(test)]
#[path = "../../tests/unit/api/stats.rs"]
mod tests;
