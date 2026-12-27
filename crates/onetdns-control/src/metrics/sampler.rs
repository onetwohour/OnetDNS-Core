//! The sampler thread: a graph history sample every second, and a log line of the last minute's
//! activity every minute.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use onetdns_core::{unix_now, unix_now_ms};

use super::totals::{Metrics, Totals};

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
    let Some(mut logged) = metrics.upgrade().map(|metrics| metrics.sample_now()) else {
        return;
    };
    let mut minute = unix_now() / 60;
    loop {
        // As the next second begins, so that a sample holds what one second counted.
        std::thread::park_timeout(Duration::from_millis(1_000 - unix_now_ms() % 1_000));
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Some(metrics) = metrics.upgrade() else {
            break;
        };
        let counted = metrics.sample_now();
        let now = unix_now() / 60;
        if now != minute {
            log_minute(&counted.since(logged), metrics.snapshot().total);
            logged = counted;
            minute = now;
        }
    }
}

/// Logs what a minute counted, unless it had no queries and lost nothing.
fn log_minute(counted: &Totals, total: u64) {
    let losses = [
        counted.dropped_log_events,
        counted.dropped_stream_events,
        counted.dropped_store_events,
        counted.persist_failures,
    ];
    if counted.total == 0 && losses == [0; 4] {
        return;
    }
    let [dropped_query_logs, dropped_live_events, dropped_store_logs, persist_failures] = losses;
    onetdns_core::info!(
        event = "metrics.minute_summary",
        queries = counted.total,
        blocked = counted.blocked,
        servfail = counted.servfail,
        total,
        avg_latency_ms = counted.avg_latency_ms().unwrap_or(0.0),
        cache_hit_pct = counted.cache_hit_pct().unwrap_or(0.0),
        dropped_query_logs,
        dropped_live_events,
        dropped_store_logs,
        persist_failures,
        "DNS activity over the last minute"
    );
}
