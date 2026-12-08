//! Error counts per transport and stage, exported as metrics. Stage names are fixed strings; keys
//! taken from the peer would grow without bound.

use std::cell::RefCell;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Transport and stage.
type Key = (&'static str, &'static str);

/// One count split into stripes, so threads recording the same error write different cache lines.
/// Malformed datagrams are recorded one by one, and a shared count would make a flood of them
/// serialize every core.
struct Counter(Box<[Stripe]>);

#[repr(align(128))]
struct Stripe(AtomicU64);

impl Counter {
    fn new() -> Self {
        let threads = std::thread::available_parallelism().map_or(1, usize::from);
        Counter(
            (0..threads.next_power_of_two().min(64))
                .map(|_| Stripe(AtomicU64::new(0)))
                .collect(),
        )
    }

    /// This thread's stripe after adding one.
    fn add(&self) -> u64 {
        let stripe = &self.0[onetdns_core::thread_slot(self.0.len())].0;
        stripe.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    fn total(&self) -> u64 {
        self.0.iter().fold(0, |total: u64, stripe| {
            total.saturating_add(stripe.0.load(Ordering::Relaxed))
        })
    }
}

/// Locked only when a thread meets a key for the first time and when the counts are read.
static COUNTERS: Mutex<Vec<(Key, Arc<Counter>)>> = Mutex::new(Vec::new());

thread_local! {
    static KNOWN: RefCell<Vec<(Key, Arc<Counter>)>> = const { RefCell::new(Vec::new()) };
}

fn registered(key: Key) -> Arc<Counter> {
    let mut counters = COUNTERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((_, counter)) = counters.iter().find(|(seen, _)| *seen == key) {
        return Arc::clone(counter);
    }
    let counter = Arc::new(Counter::new());
    counters.push((key, Arc::clone(&counter)));
    counter
}

/// Logs when this thread's count reaches a power of two, with the total over all threads.
pub fn record_error(
    transport: &'static str,
    stage: &'static str,
    peer: Option<SocketAddr>,
    detail: impl fmt::Display,
) {
    let key = (transport, stage);
    let logged = KNOWN.with(|known| {
        let mut known = known.borrow_mut();
        let index = match known.iter().position(|(seen, _)| *seen == key) {
            Some(index) => index,
            None => {
                known.push((key, registered(key)));
                known.len() - 1
            }
        };
        let counter = &known[index].1;
        let local = counter.add();
        local.is_power_of_two().then(|| counter.total())
    });
    if let Some(count) = logged {
        let peer = peer
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string());
        onetdns_core::warn!(event = "transport.error",
            transport = transport,
            stage = stage,
            peer = %peer,
            count = count,
            error = %detail,
            "Error during DNS transport"
        );
    }
}

pub fn record_quic_diagnostic(
    transport: &'static str,
    peer: Option<SocketAddr>,
    diagnostic: onetdns_quic::QuicDiagnostic,
) {
    record_error(transport, diagnostic.stage(), peer, diagnostic);
}

pub fn snapshot() -> Vec<(&'static str, &'static str, u64)> {
    let mut items: Vec<_> = COUNTERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .map(|((transport, stage), counter)| (*transport, *stage, counter.total()))
        .collect();
    items.sort_unstable();
    items
}

#[cfg(test)]
pub fn count(transport: &'static str, stage: &'static str) -> u64 {
    COUNTERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .find(|(seen, _)| *seen == (transport, stage))
        .map_or(0, |(_, counter)| counter.total())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_stage_counter() {
        let before = count("test", "parse");
        record_error("test", "parse", None, "synthetic failure");
        assert_eq!(count("test", "parse"), before.saturating_add(1));
    }

    #[test]
    fn counts_from_many_threads_add_up() {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..1_000 {
                        record_error("test_threads", "stage", None, "synthetic failure");
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(
            count("test_threads", "stage"),
            8_000,
            "스레드별로 나눈 카운트를 합치면 기록한 횟수와 같아야 합니다"
        );
    }

    #[test]
    fn snapshot_reports_recorded_counters() {
        record_error("test_snapshot", "stage", None, "synthetic failure");
        assert!(snapshot()
            .iter()
            .any(|(t, s, c)| *t == "test_snapshot" && *s == "stage" && *c >= 1));
    }

    #[test]
    fn quic_diagnostics_use_bounded_stage_counters() {
        let stage = onetdns_quic::QuicDiagnostic::LongPacketProtection.stage();
        let before = count("test_quic", stage);
        record_quic_diagnostic(
            "test_quic",
            None,
            onetdns_quic::QuicDiagnostic::LongPacketProtection,
        );
        assert_eq!(count("test_quic", stage), before.saturating_add(1));
    }
}
