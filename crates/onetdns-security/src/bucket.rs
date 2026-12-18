use std::hash::Hash;
use std::time::Instant;

use onetdns_core::{BoundedMap, Sharded};

/// Refilled lazily on lookup: no thread sweeps all keys, so the cost does not grow with the number
/// of keys.
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// This cap is the memory defence: an attacker querying from a new source each time would grow the
/// keys without bound, so keys seen once are evicted first.
const MAX_KEYS: usize = 65_536;

pub struct TokenBucket<K> {
    rate: f64,
    burst: f64,
    buckets: Sharded<BoundedMap<K, Bucket>>,
}

impl<K: Hash + Eq + Clone> TokenBucket<K> {
    /// Returns `None` for `per_second` 0, meaning no limit. A `burst` below the rate is raised to
    /// it, or queries at the normal rate would be throttled.
    pub fn new(per_second: u32, burst: u32) -> Option<Self> {
        if per_second == 0 {
            return None;
        }
        Some(Self {
            rate: per_second as f64,
            burst: burst.max(per_second) as f64,
            buckets: Sharded::maps(MAX_KEYS),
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
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn permits_then_throttles() {
        let tb: TokenBucket<IpAddr> = TokenBucket::new(1, 2).unwrap();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(tb.check(&ip));
        assert!(tb.check(&ip));
        assert!(!tb.check(&ip));

        assert!(tb.check(&"5.6.7.8".parse().unwrap()));
    }

    #[test]
    fn disabled_when_zero() {
        assert!(TokenBucket::<IpAddr>::new(0, 0).is_none());
    }

    #[test]
    fn survives_poisoned_shard() {
        let tb: TokenBucket<IpAddr> = TokenBucket::new(5, 5).unwrap();
        let ip: IpAddr = "9.9.9.9".parse().unwrap();
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = tb.buckets.lock(&ip);
            panic!("intentional poison");
        }));
        assert!(poisoned.is_err(), "패닉이 뮤텍스를 poison");

        assert!(tb.check(&ip), "poison 이후에도 정상 허용");
    }

    #[test]
    fn unique_keys_remain_bounded() {
        let tb: TokenBucket<u32> = TokenBucket::new(1, 1).unwrap();
        for key in 0..100_000u32 {
            assert!(tb.check(&key), "처음 보는 키는 토큰이 남아 있어야 합니다");
        }
        let kept: usize = tb.buckets.each().map(|map| map.len()).sum();
        assert!(kept <= MAX_KEYS, "키 {kept}개가 남았습니다");
    }

    #[test]
    fn a_new_key_spends_its_first_token_on_insert() {
        let tb: TokenBucket<u32> = TokenBucket::new(1, 3).unwrap();
        assert!(tb.check(&7) && tb.check(&7) && tb.check(&7));
        assert!(!tb.check(&7), "burst 3 이면 네 번째는 막아야 합니다");
    }

    #[test]
    fn a_refund_gives_back_one_token_up_to_the_burst() {
        let tb: TokenBucket<u32> = TokenBucket::new(1, 2).unwrap();
        assert!(tb.check(&7) && tb.check(&7));
        assert!(!tb.check(&7));
        tb.refund(&7);
        assert!(tb.check(&7), "돌려받은 토큰으로 한 번 더 허용해야 합니다");
        assert!(!tb.check(&7), "돌려받은 토큰은 하나뿐이어야 합니다");

        tb.refund(&7);
        tb.refund(&7);
        tb.refund(&7);
        assert!(tb.check(&7) && tb.check(&7));
        assert!(!tb.check(&7), "돌려받아도 burst 를 넘지 않아야 합니다");

        tb.refund(&8);
        assert_eq!(
            tb.buckets.each().map(|map| map.len()).sum::<usize>(),
            1,
            "검사한 적 없는 키는 돌려받을 토큰이 없어 버킷을 만들지 않아야 합니다"
        );
    }
}
