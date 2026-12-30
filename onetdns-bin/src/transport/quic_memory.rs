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

/// The allocation behind a connection's `Arc<QuicMemoryLease>`: the lease and the two counts.
pub(crate) const LEASE_BYTES: usize = size_of::<QuicMemoryLease>() + 2 * size_of::<usize>();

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
    /// None when the budget is full and one more connection holding `bytes` would leave each a
    /// share smaller than that; the connection is then refused. Every connection holds at least
    /// what it opens with, so this also caps connections across all listeners.
    pub(crate) fn try_new(budget: Arc<Budget>, bytes: usize) -> Option<Arc<Self>> {
        let lease = Self {
            share: Share::new(budget),
            connection: AtomicUsize::new(0),
        };
        lease.refresh(bytes).then(|| Arc::new(lease))
    }

    /// What the connection and its queries may still grow by ([`Share::room`]).
    pub(crate) fn room(&self) -> usize {
        self.share.room()
    }

    /// What [`Self::room`] would be with the connection charged `bytes`.
    pub(crate) fn room_with(&self, bytes: usize) -> usize {
        self.share
            .room_with(self.connection.load(Ordering::Relaxed), bytes)
    }

    /// Sets the connection's charge to `bytes`, what it holds now. False when the connection must
    /// close: with its queries it holds more than its share while the budget is full.
    pub(crate) fn refresh(&self, bytes: usize) -> bool {
        let current = self.connection.load(Ordering::Relaxed);
        if !self.share.resize(current, bytes) {
            return false;
        }
        self.connection.store(bytes, Ordering::Relaxed);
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
#[path = "../../tests/unit/transport/quic_memory.rs"]
mod tests;
