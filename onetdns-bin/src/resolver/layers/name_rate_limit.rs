//! Per-name query rate limit.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use onetdns_proto::{Message, Name, ResponseCode};

use super::{answer_message, outcome_to_option};
use crate::native::{ResolveOutcome, Resolver};

/// Fixed, so a flood of new names costs no memory and no name is refused for lack of room.
const COUNTERS: usize = 1 << 18;

/// Random-subdomain floods share the end of the name, so queries are counted by that suffix. Cache
/// hits count too; otherwise a cached name could be flooded without limit.
///
/// Each name counts in two counters chosen by a keyed hash and is limited only when both are over,
/// so a name is limited by mistake only if both its counters are shared with flooded names.
pub struct NameRateLimitLayer {
    inner: Arc<dyn Resolver>,
    per_sec: u32,
    /// How many labels from the end form the key.
    labels: usize,
    /// The second in the high half, the count in that second in the low half.
    counters: Box<[AtomicU64]>,
    hasher: RandomState,
}

impl NameRateLimitLayer {
    pub fn new(inner: Arc<dyn Resolver>, per_sec: u32, labels: usize) -> Self {
        NameRateLimitLayer {
            inner,
            // Room above the limit for the adds of threads racing past it, so a count never
            // carries into the second.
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

    /// Whether the counter is still within the limit. One already over it is only read, so a
    /// flooded name stops writing a line every core shares; within a second, counting is a single
    /// add that never retries.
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
mod tests {
    use super::*;
    use crate::resolver::layers::test_support::*;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use onetdns_proto::{Name, RecordType, ResponseCode};

    use crate::native::Resolver;

    #[test]
    fn name_ratelimit_caps_cache_miss_per_name() {
        let inner = Mock::new(7, 0);

        let layer = NameRateLimitLayer::new(inner.clone() as Arc<dyn Resolver>, 3, 2);
        let mut ok = 0;
        let mut limited = 0;
        for i in 0..10 {
            let name = format!("r{i}.victim.com");
            let r = layer.resolve(&query(&name, RecordType::A)).unwrap();
            if r.header.rcode == ResponseCode::ServFail.0 {
                limited += 1;
            } else {
                ok += 1;
            }
        }
        assert_eq!(ok, 3, "한도 3개만 통과");
        assert_eq!(limited, 7, "초과분은 SERVFAIL");
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            3,
            "초과분은 업스트림 미호출"
        );

        let r = layer.resolve(&query("a.other.com", RecordType::A)).unwrap();
        assert_ne!(r.header.rcode, ResponseCode::ServFail.0);
    }

    #[test]
    fn name_ratelimit_includes_response_cache_hits() {
        let inner = Mock::new(7, 0);
        let cache = crate::cache::CacheLayer::new(
            inner.clone() as Arc<dyn Resolver>,
            8,
            1,
            0,
            3_600,
            0,
            3_600,
        );
        let layer = NameRateLimitLayer::new(Arc::new(cache), 1, 2);
        let mut limited = 0;
        for _ in 0..4 {
            let response = layer
                .resolve(&query("hot.victim.example", RecordType::A))
                .unwrap();
            limited += usize::from(response.header.rcode == ResponseCode::ServFail.0);
        }
        assert!(
            limited >= 2,
            "초 경계가 한 번 끼어도 캐시 히트가 이름 제한을 우회하면 안 됨"
        );
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            1,
            "허용된 후속 질의는 응답 캐시에서 처리"
        );
    }

    #[test]
    fn a_flooded_name_stops_writing_its_counters_and_recovers_next_second() {
        let layer = NameRateLimitLayer::new(Mock::new(1, ResponseCode::NoError.0), 2, 2);
        let name = Name::from_str("x.flood.example").unwrap();
        let allowed = (0..10).filter(|_| layer.allow_in(&name, 7)).count();
        assert_eq!(allowed, 2, "한도만큼만 허용해야 합니다");
        let used: Vec<u64> = layer
            .counters
            .iter()
            .map(|counter| counter.load(Ordering::Relaxed))
            .filter(|value| *value != 0)
            .collect();
        assert_eq!(
            used,
            vec![7 << 32 | 2; 2],
            "한도를 넘은 뒤에는 카운터에 더 쓰지 않아야 합니다"
        );
        assert!(layer.allow_in(&name, 8), "다음 초에는 다시 허용해야 합니다");
        assert!(
            layer.allow_in(&Name::from_str("other.example").unwrap(), 7),
            "다른 이름은 제한에 걸리지 않아야 합니다"
        );
    }
}
