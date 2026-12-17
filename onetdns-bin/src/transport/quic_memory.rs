//! Connection memory budget shared by every DoQ and DoH3 listener. With only a per-connection cap,
//! an attacker multiplies it by the connection count. All QUIC listeners share one atomic counter,
//! and a connection returns its charge when it goes.
//!
//! Every connection may hold its share, the budget divided by the connection count, even when the
//! budget is spent. Beyond its share a connection grows only into room left, and while the total is
//! over the budget it closes at its next refresh. A few large connections therefore cannot get the
//! others closed.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

pub(crate) const QUIC_MEMORY_BUDGET: usize = 64 * 1024 * 1024;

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
    fn default() -> Self {
        Self::new(QUIC_MEMORY_BUDGET)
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

/// One connection's charge; Drop returns it on every removal path.
pub(crate) struct QuicMemoryLease {
    budget: Arc<QuicMemoryBudget>,
    charged: usize,
}

impl QuicMemoryLease {
    /// None when the budget is full and one more connection would leave each a share smaller than
    /// the base charge; the connection is then refused.
    pub(crate) fn try_new(budget: Arc<QuicMemoryBudget>) -> Option<Self> {
        budget.leases.fetch_add(1, Ordering::Relaxed);
        let mut lease = Self { budget, charged: 0 };
        if lease.charge(QUIC_CONNECTION_BASE_CHARGE) {
            Some(lease)
        } else {
            None
        }
    }

    /// Grows or shrinks the charge to match the payload held. False when the connection must close:
    /// it holds more than its share while the budget is full.
    pub(crate) fn refresh(&mut self, payload_bytes: usize) -> bool {
        self.charge(QUIC_CONNECTION_BASE_CHARGE.saturating_add(payload_bytes))
    }

    /// Growth the budget refuses leaves the existing charge, which Drop returns.
    fn charge(&mut self, target: usize) -> bool {
        if target > self.charged {
            let additional = target - self.charged;
            if !self.budget.try_reserve(additional) {
                if target > self.budget.share() {
                    return false;
                }
                self.budget.reserve_past_limit(additional);
            }
        } else {
            self.budget.release(self.charged - target);
        }
        self.charged = target;
        !self.budget.overrun() || target <= self.budget.share()
    }
}

impl Drop for QuicMemoryLease {
    fn drop(&mut self) {
        self.budget.release(self.charged);
        self.budget.leases.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: usize = QUIC_CONNECTION_BASE_CHARGE;

    #[test]
    fn leases_share_one_limit_and_release_exactly_once() {
        let budget = Arc::new(QuicMemoryBudget::new(BASE * 2 + 10));
        let mut first = QuicMemoryLease::try_new(budget.clone()).unwrap();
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
        let mut large = QuicMemoryLease::try_new(budget.clone()).unwrap();
        assert!(large.refresh(BASE * 3));
        let mut small = QuicMemoryLease::try_new(budget.clone())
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
        let mut leases: Vec<(QuicMemoryLease, usize)> = Vec::new();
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
            let charged: usize = leases.iter().map(|(lease, _)| lease.charged).sum();
            assert_eq!(budget.used_bytes(), charged);
            if round % 64 == 0 {
                let mut i = 0;
                while i < leases.len() {
                    let (lease, payload) = &mut leases[i];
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
