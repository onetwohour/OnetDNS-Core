//! Error counts per transport and stage, exported as metrics. Stage names are fixed strings; keys
//! taken from the peer would grow without bound.

use std::cell::RefCell;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use onetdns_core::Counter;

/// Transport and stage.
type Key = (&'static str, &'static str);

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
    let counter = Arc::new(Counter::default());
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
        known[index].1.sampled()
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
#[path = "../../tests/unit/transport/observe.rs"]
mod tests;
