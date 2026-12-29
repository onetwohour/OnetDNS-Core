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
mod tests {
    use super::*;

    /// What each connection here opens with.
    const OPENING: usize = 1000;

    #[test]
    fn leases_share_one_limit_and_release_exactly_once() {
        let budget = Arc::new(Budget::new(OPENING * 2 + 10));
        let first = QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap();
        let second = QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap();
        assert!(
            QuicMemoryLease::try_new(budget.clone(), OPENING).is_none(),
            "세 번째 연결은 남은 자리에도, 나눈 몫에도 들지 않습니다"
        );
        assert!(first.refresh(OPENING + 10));
        assert_eq!(budget.used(), budget.limit());
        assert!(
            !first.refresh(OPENING + 11),
            "몫을 넘어 자라려면 남은 자리가 있어야 합니다"
        );
        assert!(!first.refresh(usize::MAX));
        assert_eq!(budget.used(), budget.limit());

        drop(first);
        assert_eq!(budget.used(), OPENING);
        drop(second);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn a_full_budget_closes_the_connection_above_its_share() {
        let budget = Arc::new(Budget::new(OPENING * 4));
        let large = QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap();
        assert!(large.refresh(OPENING * 4));
        let small = QuicMemoryLease::try_new(budget.clone(), OPENING)
            .expect("찬 예산에서도 새 연결은 제 몫을 받아야 합니다");
        assert!(
            small.refresh(OPENING + 100),
            "몫 안에서 자란 것은 남아야 합니다"
        );
        assert!(budget.used() > budget.limit());
        assert!(
            !large.refresh(OPENING * 4),
            "예산을 넘긴 동안 몫보다 많이 쥔 연결은 닫혀야 합니다"
        );
        drop(large);
        assert!(small.refresh(OPENING + 100));
        assert!(budget.used() <= budget.limit());
    }

    #[test]
    fn no_connection_opens_while_the_budget_is_overspent() {
        let budget = Arc::new(Budget::new(OPENING * 4));
        let large = QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap();
        assert!(large.refresh(OPENING * 4));
        let _small = QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap();
        assert!(budget.used() > budget.limit());
        assert!(
            QuicMemoryLease::try_new(budget.clone(), OPENING).is_none(),
            "넘친 예산에서 새 연결을 받았습니다"
        );
        drop(large);
        assert!(
            QuicMemoryLease::try_new(budget.clone(), OPENING).is_some(),
            "넘친 상태가 끝났는데 새 연결을 받지 않았습니다"
        );
    }
}
