//! Connection memory budget shared by every DoQ and DoH3 listener. With only a per-connection cap,
//! an attacker multiplies it by the connection count. All QUIC listeners share one atomic counter,
//! and a connection returns its charge once it and its queries in flight are gone.
//!
//! Every connection may hold its share, the budget divided by the connection count, even when the
//! budget is spent; what its queries and their answers hold on the way to a worker and back counts
//! as its own. Beyond its share a connection grows only into room left, and while the total is over
//! the budget it closes at its next refresh. A few large connections therefore cannot get the
//! others closed.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

/// Cost outside payload accounting: connection state, map buckets, crypto state. It also makes the
/// budget a cap on connections across all listeners.
pub(crate) const QUIC_CONNECTION_BASE_CHARGE: usize = 32 * 1024;

pub(crate) struct QuicMemoryBudget {
    used: AtomicUsize,
    leases: AtomicUsize,
    limit: usize,
}

pub(crate) struct QuicRunControl {
    /// Server-wide shutdown.
    shutdown: Arc<AtomicBool>,
    /// This listener only.
    stop: Arc<AtomicBool>,
    memory_budget: Arc<QuicMemoryBudget>,
}

impl QuicRunControl {
    pub(crate) fn new(
        shutdown: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
        memory_budget: Arc<QuicMemoryBudget>,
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

    pub(crate) fn memory_budget(&self) -> &Arc<QuicMemoryBudget> {
        &self.memory_budget
    }
}

impl Default for QuicMemoryBudget {
    /// A quarter of the memory the process may use; the rest stays for the caches, filters, zones
    /// and the other transports.
    fn default() -> Self {
        Self::new(onetdns_core::memory::limit() / 4)
    }
}

impl QuicMemoryBudget {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            leases: AtomicUsize::new(0),
            limit,
        }
    }

    fn try_reserve(&self, bytes: usize) -> bool {
        self.used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|next| *next <= self.limit)
            })
            .is_ok()
    }

    /// For a connection within its share; all shares together fit the limit.
    fn reserve_past_limit(&self, bytes: usize) {
        self.used.fetch_add(bytes, Ordering::Relaxed);
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let released = self
            .used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_sub(bytes)
            })
            .is_ok();
        debug_assert!(released, "QUIC memory charge must never go negative");
    }

    fn share(&self) -> usize {
        self.limit / self.leases.load(Ordering::Relaxed).max(1)
    }

    fn overrun(&self) -> bool {
        self.used.load(Ordering::Relaxed) > self.limit
    }

    pub(crate) fn used_bytes(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    pub(crate) fn limit_bytes(&self) -> usize {
        self.limit
    }
}

/// One connection's charge. Its queries in flight and their answers hold it too, so it is returned
/// when the last of them is gone, which may be after the connection.
pub(crate) struct QuicMemoryLease {
    budget: Arc<QuicMemoryBudget>,
    /// What the connection holds; only the listener that holds the connection changes it.
    connection: AtomicUsize,
    /// What its queries and their answers hold outside the connection; see [`QueryCharge`].
    queries: AtomicUsize,
}

impl QuicMemoryLease {
    /// None when the budget is full and one more connection would leave each a share smaller than
    /// the base charge; the connection is then refused.
    pub(crate) fn try_new(budget: Arc<QuicMemoryBudget>) -> Option<Arc<Self>> {
        budget.leases.fetch_add(1, Ordering::Relaxed);
        let lease = Self {
            budget,
            connection: AtomicUsize::new(0),
            queries: AtomicUsize::new(0),
        };
        lease.refresh(0).then(|| Arc::new(lease))
    }

    /// Grows or shrinks the connection's charge to match the payload it holds. False when the
    /// connection must close: with its queries it holds more than its share while the budget is
    /// full.
    pub(crate) fn refresh(&self, payload_bytes: usize) -> bool {
        let current = self.connection.load(Ordering::Relaxed);
        let target = QUIC_CONNECTION_BASE_CHARGE.saturating_add(payload_bytes);
        if !self.resize(&self.connection, current, target) {
            return false;
        }
        !self.budget.overrun() || self.held() <= self.budget.share()
    }

    fn held(&self) -> usize {
        self.connection
            .load(Ordering::Relaxed)
            .saturating_add(self.queries.load(Ordering::Relaxed))
    }

    /// Moves the `current` bytes the caller holds in `part` to `target`. Growth the budget refuses
    /// fails, leaving `part` as it was, when it would take the lease past its share.
    fn resize(&self, part: &AtomicUsize, current: usize, target: usize) -> bool {
        if target > current {
            let additional = target - current;
            if !self.budget.try_reserve(additional) {
                if self.held().saturating_add(additional) > self.budget.share() {
                    return false;
                }
                self.budget.reserve_past_limit(additional);
            }
            part.fetch_add(additional, Ordering::Relaxed);
        } else {
            part.fetch_sub(current - target, Ordering::Relaxed);
            self.budget.release(current - target);
        }
        true
    }
}

impl Drop for QuicMemoryLease {
    fn drop(&mut self) {
        self.budget.release(*self.connection.get_mut());
        self.budget.leases.fetch_sub(1, Ordering::Relaxed);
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
        let fits = self.lease.resize(&self.lease.queries, self.bytes, bytes);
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
        let budget = Arc::new(QuicMemoryBudget::new(BASE * 2 + 10));
        let first = QuicMemoryLease::try_new(budget.clone()).unwrap();
        let second = QuicMemoryLease::try_new(budget.clone()).unwrap();
        assert!(
            QuicMemoryLease::try_new(budget.clone()).is_none(),
            "a third connection fits neither the room left nor a share of the base charge"
        );
        assert!(first.refresh(10));
        assert_eq!(budget.used_bytes(), budget.limit_bytes());
        assert!(!first.refresh(11), "growth past the share needs room left");
        assert!(!first.refresh(usize::MAX));
        assert_eq!(budget.used_bytes(), budget.limit_bytes());

        drop(first);
        assert_eq!(budget.used_bytes(), BASE);
        drop(second);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn a_full_budget_closes_the_connection_above_its_share() {
        let budget = Arc::new(QuicMemoryBudget::new(BASE * 4));
        let large = QuicMemoryLease::try_new(budget.clone()).unwrap();
        assert!(large.refresh(BASE * 3));
        let small = QuicMemoryLease::try_new(budget.clone())
            .expect("a new connection gets its share of a full budget");
        assert!(small.refresh(100), "growth within the share is kept");
        assert!(budget.used_bytes() > budget.limit_bytes());
        assert!(
            !large.refresh(BASE * 3),
            "a connection above its share closes while the budget is overrun"
        );
        drop(large);
        assert!(small.refresh(100));
        assert!(budget.used_bytes() <= budget.limit_bytes());
    }

    #[test]
    /// Each refresh tells whether the connection may stay, and a sweep over all of them is what the
    /// listener timer does.
    fn a_connection_within_its_share_stays_and_one_sweep_ends_an_overrun() {
        let limit = BASE * 8;
        let budget = Arc::new(QuicMemoryBudget::new(limit));
        let mut leases: Vec<(Arc<QuicMemoryLease>, usize)> = Vec::new();
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for round in 0..20_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let pick = (state >> 32) as usize;
            match state % 4 {
                0 => {
                    let lease = QuicMemoryLease::try_new(budget.clone());
                    if leases.len() < limit / BASE {
                        assert!(
                            lease.is_some(),
                            "a connection under the count cap was refused"
                        );
                    }
                    leases.extend(lease.map(|lease| (lease, 0)));
                }
                1 if !leases.is_empty() => {
                    leases.swap_remove(pick % leases.len());
                }
                _ if !leases.is_empty() => {
                    let i = pick % leases.len();
                    let payload = (state >> 16) as usize % (limit / 2);
                    let within = BASE + payload <= limit / leases.len();
                    if leases[i].0.refresh(payload) {
                        leases[i].1 = payload;
                    } else {
                        assert!(!within, "a connection within its share was closed");
                        leases.swap_remove(i);
                    }
                }
                _ => {}
            }
            let charged: usize = leases.iter().map(|(lease, _)| lease.held()).sum();
            assert_eq!(budget.used_bytes(), charged);
            if round % 64 == 0 {
                let mut i = 0;
                while i < leases.len() {
                    let (lease, payload) = &leases[i];
                    if lease.refresh(*payload) {
                        i += 1;
                    } else {
                        leases.swap_remove(i);
                    }
                }
                assert!(
                    budget.used_bytes() <= limit,
                    "a sweep left the budget overrun"
                );
            }
        }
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
