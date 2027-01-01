use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_core::Uptime;
use onetdns_proto::{Message, Name, ResponseCode};
use onetdns_security::bucket::limiter_bytes;

use super::answer_message;

/// More than a core answers in a second with the fast paths closed, each counted twice.
const COUNTS_PER_CORE: usize = 1 << 18;

fn new_counters(per_sec: u32, cores: usize, bytes: usize) -> Box<[AtomicU64]> {
    let wanted = (4 * COUNTS_PER_CORE * cores / per_sec as usize).next_power_of_two();
    let room = (bytes / size_of::<AtomicU64>()).max(2);
    let counters = wanted.clamp(2, 1 << room.ilog2());
    (0..counters).map(|_| AtomicU64::new(0)).collect()
}

/// By the end of the name, which random-subdomain floods share.
pub struct NameRateLimitLayer {
    per_sec: u32,
    labels: usize,
    /// The second in the high half, the count in that second in the low half.
    counters: Box<[AtomicU64]>,
    hasher: RandomState,
}

impl NameRateLimitLayer {
    pub fn new(per_sec: u32, labels: usize) -> Self {
        // Room for racing adds, so a count never carries into the second.
        let per_sec = per_sec.clamp(1, u32::MAX >> 1);
        NameRateLimitLayer {
            per_sec,
            labels: labels.max(1),
            counters: new_counters(per_sec, onetdns_runtime::worker_count(0), limiter_bytes()),
            hasher: RandomState::new(),
        }
    }

    pub(crate) fn refusal(&self, req: &Message, now: Uptime) -> Option<Message> {
        let q = req.question.as_ref()?;
        if self.allow_in(&q.name, second_of(now)) {
            return None;
        }
        let mut refusal = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
        refusal.header.rcode = ResponseCode::ServFail.0;
        Some(refusal)
    }

    pub(crate) fn refund(&self, req: &Message, now: Uptime) {
        if let Some(q) = req.question.as_ref() {
            let second = second_of(now);
            for counter in self.counters_of(&q.name) {
                let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                    (count >> 32 == second && count as u32 > 0).then(|| count - 1)
                });
            }
        }
    }

    fn allow_in(&self, name: &Name, second: u64) -> bool {
        let [first, other] = self.counters_of(name);
        let first = self.count(first, second);
        let other = self.count(other, second);
        first || other
    }

    fn counters_of(&self, name: &Name) -> [&AtomicU64; 2] {
        let mut key = [0u8; 255];
        let key = name
            .canonical_suffix_key_into(self.labels, &mut key)
            .unwrap_or_default();
        let hash = self.hasher.hash_one(key);
        let mask = self.counters.len() - 1;
        let first = hash as usize & mask;
        let mut other = (hash >> 32) as usize & mask;
        if other == first {
            other ^= 1;
        }
        [&self.counters[first], &self.counters[other]]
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

fn second_of(now: Uptime) -> u64 {
    now.since_boot().as_secs() & u64::from(u32::MAX)
}

#[cfg(test)]
#[path = "../../tests/unit/layers/name_rate_limit.rs"]
mod tests;
