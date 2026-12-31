use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use onetdns_proto::{Message, Name, ResponseCode};

use super::{answer_message, outcome_to_option};
use crate::native::{ResolveOutcome, Resolver};

/// Fixed, so a flood of new names costs no memory.
const COUNTERS: usize = 1 << 18;

/// By the end of the name, which random-subdomain floods share.
pub struct NameRateLimitLayer {
    inner: Arc<dyn Resolver>,
    per_sec: u32,
    labels: usize,
    /// The second in the high half, the count in that second in the low half.
    counters: Box<[AtomicU64]>,
    hasher: RandomState,
}

impl NameRateLimitLayer {
    pub fn new(inner: Arc<dyn Resolver>, per_sec: u32, labels: usize) -> Self {
        NameRateLimitLayer {
            inner,
            // Room for racing adds, so a count never carries into the second.
            per_sec: per_sec.clamp(1, u32::MAX >> 1),
            labels: labels.max(1),
            counters: (0..COUNTERS).map(|_| AtomicU64::new(0)).collect(),
            hasher: RandomState::new(),
        }
    }

    fn allow(&self, name: &Name) -> bool {
        self.allow_in(name, onetdns_core::unix_now() & u64::from(u32::MAX))
    }

    fn allow_in(&self, name: &Name, second: u64) -> bool {
        let mut key = [0u8; 255];
        let key = name
            .canonical_suffix_key_into(self.labels, &mut key)
            .unwrap_or_default();
        let hash = self.hasher.hash_one(key);
        let first = hash as usize & (COUNTERS - 1);
        let mut second_counter = (hash >> 32) as usize & (COUNTERS - 1);
        if second_counter == first {
            second_counter ^= 1;
        }
        let first = self.count(&self.counters[first], second);
        let second = self.count(&self.counters[second_counter], second);
        first || second
    }

    /// One over the limit is only read, so a flood does not write a shared line.
    fn count(&self, counter: &AtomicU64, second: u64) -> bool {
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            if current >> 32 == second {
                if current as u32 >= self.per_sec {
                    return false;
                }
                return (counter.fetch_add(1, Ordering::Relaxed) as u32) < self.per_sec;
            }
            match counter.compare_exchange_weak(
                current,
                second << 32 | 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }
}

impl Resolver for NameRateLimitLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        if let Some(q) = req.questions.first() {
            if !self.allow(&q.name) {
                let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
                m.header.rcode = ResponseCode::ServFail.0;
                return ResolveOutcome::Response(m);
            }
        }
        self.inner.resolve_outcome(req)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/name_rate_limit.rs"]
mod tests;
