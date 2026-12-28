//! Stats, the query log and top lists as JSON, and metrics in Prometheus text format.

use onetdns_core::{json, unix_now, Transport};

use super::AppState;
use crate::metrics::{GraphRange, QueryEvent, Totals};

pub(super) fn event_json(e: &QueryEvent) -> String {
    e.to_json()
}

fn metrics_obj(m: &Totals) -> String {
    let by_t: Vec<String> = by_transport(m)
        .map(|(t, c)| format!("{}:{}", json::escape(t), c))
        .collect();
    format!(
        "{{\"total\":{},\"resolved\":{},\"blocked\":{},\"rewritten\":{},\"denied\":{},\"refused\":{},\"throttled\":{},\"servfail\":{},\"by_transport\":{{{}}},\"avg_latency_ms\":{},\"cache_hit_pct\":{},\"dropped_log_events\":{},\"dropped_stat_events\":{},\"dropped_stream_events\":{},\"dropped_store_events\":{},\"persist_failures\":{}}}",
        m.total, m.resolved, m.blocked, m.rewritten, m.denied, m.refused, m.throttled, m.servfail, by_t.join(","),
        average(m.avg_latency_ms()), average(m.cache_hit_pct()), m.dropped_log_events, m.dropped_stat_events, m.dropped_stream_events, m.dropped_store_events, m.persist_failures
    )
}

fn by_transport(m: &Totals) -> impl Iterator<Item = (&'static str, u64)> + '_ {
    Transport::ALL
        .into_iter()
        .map(|transport| (transport.name(), m.by_transport[transport.index()]))
}

/// `null` where nothing was measured.
fn average(value: Option<f64>) -> String {
    value.map_or_else(|| "null".to_string(), |value| format!("{value:.3}"))
}

pub(super) fn stats_json(st: &AppState) -> String {
    let m = st.stats.metrics.snapshot();
    let recent: Vec<String> = st.stats.recent(2_000).iter().map(event_json).collect();
    format!(
        "{{\"metrics\":{},\"recent\":[{}]}}",
        metrics_obj(&m),
        recent.join(",")
    )
}

pub(super) fn metrics_only_json(st: &AppState) -> String {
    let m = st.stats.metrics.snapshot();
    format!("{{\"metrics\":{}}}", metrics_obj(&m))
}

pub(super) fn recent_json(st: &AppState) -> String {
    let recent: Vec<String> = st.stats.recent(2_000).iter().map(event_json).collect();
    format!("{{\"recent\":[{}]}}", recent.join(","))
}

pub(super) fn stats_history_json(st: &AppState, range: GraphRange) -> String {
    let now_sec = unix_now();
    let items = st
        .stats
        .metrics
        .history(range, now_sec)
        .iter()
        .map(|point| {
            format!(
                "{{\"ts_ms\":{},\"queries\":{},\"blocked\":{},\"avg_latency_ms\":{},\"cache_hit_pct\":{}}}",
                point.ts_ms,
                point.queries,
                point.blocked,
                average(point.avg_latency_ms),
                average(point.cache_hit_pct)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"range_secs\":{},\"bucket_secs\":{},\"now_ms\":{},\"points\":[{items}]}}",
        range.secs,
        range.bin_secs,
        now_sec * 1_000
    )
}

pub(super) fn top_json(st: &AppState) -> String {
    let t = st.stats.top(20);
    let pairs = |v: &[(String, u64)]| -> String {
        v.iter()
            .map(|(k, c)| format!("[{},{}]", json::escape(k), c))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "{{\"domains\":[{}],\"blocked\":[{}],\"clients\":[{}]}}",
        pairs(&t.domains),
        pairs(&t.blocked),
        pairs(&t.clients)
    )
}

/// Prometheus text format.
#[expect(clippy::too_many_lines)]
pub(super) fn metrics_text(st: &AppState) -> String {
    let m = st.stats.metrics.snapshot();
    let mut s = String::new();
    let line = |s: &mut String, name: &str, help: &str, val: u64| {
        s.push_str(&format!(
            "# TYPE {name} counter\n# HELP {name} {help}\n{name} {val}\n"
        ));
    };
    line(&mut s, "onetdns_queries_total", "Total queries", m.total);
    line(
        &mut s,
        "onetdns_resolved_total",
        "Resolved responses; rewritten ones count in onetdns_rewritten_total",
        m.resolved,
    );
    line(
        &mut s,
        "onetdns_blocked_total",
        "Blocked DNS responses",
        m.blocked,
    );
    line(
        &mut s,
        "onetdns_rewritten_total",
        "Rewritten responses",
        m.rewritten,
    );
    line(
        &mut s,
        "onetdns_denied_total",
        "Requests refused by access control rules",
        m.denied,
    );
    line(
        &mut s,
        "onetdns_refused_total",
        "Requests answered with REFUSED",
        m.refused,
    );
    line(
        &mut s,
        "onetdns_throttled_total",
        "Requests rejected by rate limiting",
        m.throttled,
    );
    line(
        &mut s,
        "onetdns_servfail_total",
        "Server failure (SERVFAIL) responses",
        m.servfail,
    );
    line(
        &mut s,
        "onetdns_cache_hits_total",
        "Response cache hits",
        m.cache_hits,
    );
    line(
        &mut s,
        "onetdns_cache_lookups_total",
        "Response cache lookups",
        m.cache_lookups,
    );
    line(
        &mut s,
        "onetdns_query_latency_microseconds_total",
        "Total processing time. Divide by the count for the average",
        m.latency_sum_us,
    );
    line(
        &mut s,
        "onetdns_query_latency_measured_total",
        "Queries with measured processing time",
        m.latency_count,
    );
    line(
        &mut s,
        "onetdns_dropped_log_events_total",
        "Query log records dropped because collection slots were full, with their top-list counts. Total query counts are unaffected",
        m.dropped_log_events,
    );
    line(
        &mut s,
        "onetdns_dropped_stat_events_total",
        "Unlogged queries that lost top-list attribution because collection slots were full. Total query counts are unaffected",
        m.dropped_stat_events,
    );
    line(
        &mut s,
        "onetdns_dropped_stream_events_total",
        "Live query log subscribers closed because they fell behind",
        m.dropped_stream_events,
    );
    line(
        &mut s,
        "onetdns_dropped_store_events_total",
        "Query log records dropped before they could be saved to disk",
        m.dropped_store_events,
    );
    line(
        &mut s,
        "onetdns_persist_failures_total",
        "Failures saving stats or the query log",
        m.persist_failures,
    );
    line(
        &mut s,
        "onetdns_request_panics_total",
        "Request handling faults isolated and recovered",
        onetdns_core::isolation::request_panic_count(),
    );
    let supervisor_restarts = std::env::var("ONETDNS_SUPERVISOR_RESTARTS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    line(
        &mut s,
        "onetdns_supervisor_restarts_total",
        "DNS worker processes restarted by the supervisor",
        supervisor_restarts,
    );
    s.push_str("# TYPE onetdns_queries_by_transport counter\n");
    for (t, c) in by_transport(&m) {
        s.push_str(&format!(
            "onetdns_queries_by_transport{{transport=\"{t}\"}} {c}\n"
        ));
    }
    s.push_str(&(st.controls.metrics_extra)());
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testing::test_state;

    #[test]
    fn prometheus_exposes_fault_recovery_counters() {
        let text = metrics_text(&test_state("adm", "ro"));
        assert!(text.contains("onetdns_request_panics_total"));
        assert!(text.contains("onetdns_supervisor_restarts_total"));
    }

    #[test]
    fn prometheus_appends_extra_metrics_from_controls() {
        let text = metrics_text(&test_state("adm", "ro"));
        assert!(
            text.contains("onetdns_transport_errors_total{transport=\"doh\",stage=\"accept\"} 3")
        );
    }

    #[test]
    fn prometheus_exposes_cache_and_overload_counters() {
        let text = metrics_text(&test_state("adm", "ro"));
        assert!(text.contains("onetdns_cache_hits_total"));
        assert!(text.contains("onetdns_cache_lookups_total"));
        assert!(text.contains("onetdns_dropped_log_events_total"));
        assert!(text.contains("onetdns_dropped_stream_events_total"));
        assert!(text.contains("onetdns_dropped_store_events_total"));
        assert!(text.contains("onetdns_persist_failures_total"));
    }

    #[test]
    /// Derived from `Action::ALL`, so a new disposition must be exported; a fixed list here would
    /// keep passing.
    fn prometheus_exports_every_query_disposition() {
        let text = metrics_text(&test_state("adm", "ro"));
        for action in crate::metrics::Action::ALL {
            let metric = format!("onetdns_{}_total", action.name());
            assert!(
                text.contains(&metric),
                "{metric}이 /metrics에 없습니다. 처분이 빠지면 총 질의 수가 처분 합과 어긋납니다"
            );
        }
    }
}
