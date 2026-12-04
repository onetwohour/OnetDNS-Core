//! The sampler thread: a graph history sample every second, and a log line of the last minute's
//! activity every minute.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use super::totals::{Metrics, MetricsSnapshot};

/// Starts the thread. It ends when `stop` is set or the metrics are dropped.
pub(super) fn spawn(metrics: Weak<Metrics>, stop: Arc<AtomicBool>) -> Option<JoinHandle<()>> {
    let spawned = std::thread::Builder::new()
        .name("onetdns-metrics-sampler".into())
        .spawn(move || run(&metrics, &stop));
    match spawned {
        Ok(thread) => Some(thread),
        Err(error) => {
            onetdns_core::warn!(event = "metrics.sampler_start_failed", %error, "Could not start the time-series statistics thread; time-series recording is disabled");
            None
        }
    }
}

fn run(metrics: &Weak<Metrics>, stop: &AtomicBool) {
    let Some(mut last) = metrics.upgrade().map(|metrics| metrics.snapshot()) else {
        return;
    };
    let mut seconds = 0u64;
    loop {
        std::thread::park_timeout(Duration::from_secs(1));
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Some(metrics) = metrics.upgrade() else {
            break;
        };
        metrics.sample_now();
        seconds = seconds.saturating_add(1);
        if seconds % 60 == 0 {
            let now = metrics.snapshot();
            log_minute(&last, &now);
            last = now;
        }
    }
}

/// Logs what changed between two snapshots a minute apart, unless nothing did.
fn log_minute(last: &MetricsSnapshot, now: &MetricsSnapshot) {
    let latency_count = now.latency_count.saturating_sub(last.latency_count);
    let avg_latency_ms = if latency_count > 0 {
        now.latency_sum_us.saturating_sub(last.latency_sum_us) as f64
            / latency_count as f64
            / 1_000.0
    } else {
        0.0
    };
    let cache_lookups = now.cache_lookups.saturating_sub(last.cache_lookups);
    let cache_hit_pct = if cache_lookups > 0 {
        now.cache_hits.saturating_sub(last.cache_hits) as f64 * 100.0 / cache_lookups as f64
    } else {
        0.0
    };
    let dropped_query_logs = now
        .dropped_log_events
        .saturating_sub(last.dropped_log_events);
    let dropped_live_events = now
        .dropped_stream_events
        .saturating_sub(last.dropped_stream_events);
    let dropped_store_logs = now
        .dropped_store_events
        .saturating_sub(last.dropped_store_events);
    let persist_failures = now.persist_failures.saturating_sub(last.persist_failures);
    if now.total == last.total
        && dropped_query_logs == 0
        && dropped_live_events == 0
        && dropped_store_logs == 0
        && persist_failures == 0
    {
        return;
    }
    onetdns_core::info!(
        event = "metrics.minute_summary",
        queries = now.total.saturating_sub(last.total),
        blocked = now.blocked.saturating_sub(last.blocked),
        servfail = now.servfail.saturating_sub(last.servfail),
        total = now.total,
        avg_latency_ms,
        cache_hit_pct,
        dropped_query_logs,
        dropped_live_events,
        dropped_store_logs,
        persist_failures,
        "DNS activity over the last minute"
    );
}
