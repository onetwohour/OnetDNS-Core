use std::hash::Hash;
use std::time::Instant;

use onetdns_core::memory::Holder;
use onetdns_core::{BoundedMap, Sharded};

/// Refilled lazily on lookup: no thread sweeps all keys, so the cost does not grow with the number
/// of keys.
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// The buckets one limiter keeps. An attacker querying from a new source each time adds a key per
/// query, so the keys fill what memory allows and keys seen once are evicted first. The two
/// limiters, per source and per subnet, each take half of the rate limits' share.
fn capacity<K>() -> usize {
    Holder::RateLimitBuckets.bytes() / 2 / BoundedMap::<K, Bucket>::ENTRY_BYTES
}

pub struct TokenBucket<K> {
    rate: f64,
    burst: f64,
    buckets: Sharded<BoundedMap<K, Bucket>>,
}

impl<K: Hash + Eq + Clone> TokenBucket<K> {
    /// Returns `None` for `per_second` 0, meaning no limit. A `burst` below the rate is raised to
    /// it, or queries at the normal rate would be throttled.
    pub fn new(per_second: u32, burst: u32) -> Option<Self> {
        Self::with_capacity(per_second, burst, capacity::<K>())
    }

    /// `new` with room for `capacity` buckets.
    fn with_capacity(per_second: u32, burst: u32, capacity: usize) -> Option<Self> {
        if per_second == 0 {
            return None;
        }
        Some(Self {
            rate: per_second as f64,
            burst: burst.max(per_second) as f64,
            buckets: Sharded::maps(capacity),
        })
    }

    /// Refills for the elapsed time, capped at the burst, then takes one token. Returns false over
    /// the limit.
    pub fn check(&self, key: &K) -> bool {
        let hash = self.buckets.hash(key);
        let now = Instant::now();
        let mut map = self.buckets.lock_hashed(hash);
        let Some(bucket) = map.get_mut_hashed(hash, key) else {
            map.put(
                key.clone(),
                Bucket {
                    tokens: self.burst - 1.0,
                    last: now,
                },
            );
            return true;
        };
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Puts back the token a permitting `check` took; the next `check` caps the tokens at the burst.
    /// Not a use of the key, so it keeps no key from eviction.
    pub fn refund(&self, key: &K) {
        if let Some(bucket) = self.buckets.lock(key).peek_mut(key) {
            bucket.tokens += 1.0;
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/bucket.rs"]
mod tests;
