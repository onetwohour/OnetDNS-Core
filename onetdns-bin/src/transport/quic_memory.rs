//! Connection memory budget shared by every DoQ and DoH3 listener. With only a per-connection cap,
//! an attacker multiplies it by the connection count. All QUIC listeners draw on one
//! `onetdns_core::memory::Budget`, and a connection returns its share once it and its queries in
//! flight are gone.
//!
//! What a connection's queries and their answers hold on the way to a worker and back counts as
//! the connection's own. A connection holding more than its share of a spent budget closes at its
//! next refresh, so a few large connections cannot get the others closed.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use onetdns_core::memory::{Budget, Holder, Share};

/// Cost outside payload accounting: connection state, map buckets, crypto state. It also makes the
/// budget a cap on connections across all listeners.
pub(crate) const QUIC_CONNECTION_BASE_CHARGE: usize = 32 * 1024;

/// What DoQ and DoH3 connections on every address may hold together.
pub(crate) fn budget() -> Arc<Budget> {
    Arc::new(Budget::new(Holder::QuicConnections.bytes()))
}

pub(crate) struct QuicRunControl {
    /// Server-wide shutdown.
    shutdown: Arc<AtomicBool>,
    /// This listener only.
    stop: Arc<AtomicBool>,
    memory_budget: Arc<Budget>,
}

impl QuicRunControl {
    pub(crate) fn new(
        shutdown: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
        memory_budget: Arc<Budget>,
    ) -> Self {
        Self {
            shutdown,
            stop,
            memory_budget,
        }
    }

    pub(crate) fn should_stop(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed) || self.stop.load(Ordering::Relaxed)
    }

    /// Server shutdown: connections close at once instead of finishing their queries.
    pub(crate) fn aborted(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed)
    }

    pub(crate) fn memory_budget(&self) -> &Arc<Budget> {
        &self.memory_budget
    }
}

/// One connection's charge. Its queries in flight and their answers hold it too, so it is returned
/// when the last of them is gone, which may be after the connection.
pub(crate) struct QuicMemoryLease {
    share: Share,
    /// What the connection holds; only the listener that holds the connection changes it.
    connection: AtomicUsize,
}

impl QuicMemoryLease {
    /// None when the budget is full and one more connection would leave each a share smaller than
    /// the base charge; the connection is then refused.
    pub(crate) fn try_new(budget: Arc<Budget>) -> Option<Arc<Self>> {
        let lease = Self {
            share: Share::new(budget),
            connection: AtomicUsize::new(0),
        };
        lease.refresh(0).then(|| Arc::new(lease))
    }

    /// Grows or shrinks the connection's charge to match the payload it holds. False when the
    /// connection must close: with its queries it holds more than its share while the budget is
    /// full.
    pub(crate) fn refresh(&self, payload_bytes: usize) -> bool {
        let current = self.connection.load(Ordering::Relaxed);
        let target = QUIC_CONNECTION_BASE_CHARGE.saturating_add(payload_bytes);
        if !self.share.resize(current, target) {
            return false;
        }
        self.connection.store(target, Ordering::Relaxed);
        self.share.fits()
    }
}

/// The bytes one query or its answer holds outside its connection, on the way to a worker and
/// back. The connection's lease carries them until the charge is dropped.
pub(crate) struct QueryCharge {
    lease: Arc<QuicMemoryLease>,
    bytes: usize,
}

impl QueryCharge {
    pub(crate) fn new(lease: Arc<QuicMemoryLease>) -> Self {
        Self { lease, bytes: 0 }
    }

    /// False, leaving the charge as it was, when the connection would then hold more than its
    /// share of a full budget.
    pub(crate) fn set(&mut self, bytes: usize) -> bool {
        let fits = self.lease.share.resize(self.bytes, bytes);
        if fits {
            self.bytes = bytes;
        }
        fits
    }
}

impl Drop for QueryCharge {
    fn drop(&mut self) {
        self.set(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: usize = QUIC_CONNECTION_BASE_CHARGE;

    #[test]
    fn leases_share_one_limit_and_release_exactly_once() {
        let budget = Arc::new(Budget::new(BASE * 2 + 10));
        let first = QuicMemoryLease::try_new(budget.clone()).unwrap();
        let second = QuicMemoryLease::try_new(budget.clone()).unwrap();
        assert!(
            QuicMemoryLease::try_new(budget.clone()).is_none(),
            "a third connection fits neither the room left nor a share of the base charge"
        );
        assert!(first.refresh(10));
        assert_eq!(budget.used(), budget.limit());
        assert!(!first.refresh(11), "growth past the share needs room left");
        assert!(!first.refresh(usize::MAX));
        assert_eq!(budget.used(), budget.limit());

        drop(first);
        assert_eq!(budget.used(), BASE);
        drop(second);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn a_full_budget_closes_the_connection_above_its_share() {
        let budget = Arc::new(Budget::new(BASE * 4));
        let large = QuicMemoryLease::try_new(budget.clone()).unwrap();
        assert!(large.refresh(BASE * 3));
        let small = QuicMemoryLease::try_new(budget.clone())
            .expect("a new connection gets its share of a full budget");
        assert!(small.refresh(100), "growth within the share is kept");
        assert!(budget.used() > budget.limit());
        assert!(
            !large.refresh(BASE * 3),
            "a connection above its share closes while the budget is overrun"
        );
        drop(large);
        assert!(small.refresh(100));
        assert!(budget.used() <= budget.limit());
    }

    #[test]
    fn base_charge_covers_inline_quic_state_with_metadata_headroom() {
        let connection = std::mem::size_of::<onetdns_quic::Connection>();
        let h3 = std::mem::size_of::<onetdns_quic::H3Connection>();
        let largest = connection.max(h3);
        assert!(
            largest <= QUIC_CONNECTION_BASE_CHARGE / 2,
            "inline state {largest}B leaves too little room in the base charge"
        );
    }
}
