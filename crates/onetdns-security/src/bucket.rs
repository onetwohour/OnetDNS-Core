use std::hash::Hash;
use std::time::Instant;

use onetdns_core::memory::Holder;
use onetdns_core::{BoundedMap, Sharded};

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// The limiters per source, per subnet and per name each take a third.
pub fn limiter_bytes() -> usize {
    Holder::RateLimitBuckets.bytes() / 3
}

pub struct TokenBucket<K> {
    rate: f64,
    burst: f64,
    buckets: Sharded<BoundedMap<K, Bucket>>,
}

impl<K: Hash + Eq + Clone> TokenBucket<K> {
    pub fn new(per_second: u32, burst: u32) -> Option<Self> {
        let capacity = limiter_bytes() / BoundedMap::<K, Bucket>::ENTRY_BYTES;
        Self::with_capacity(per_second, burst, capacity)
    }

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

    pub fn refund(&self, key: &K) {
        if let Some(bucket) = self.buckets.lock(key).peek_mut(key) {
            bucket.tokens += 1.0;
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/bucket.rs"]
mod tests;
