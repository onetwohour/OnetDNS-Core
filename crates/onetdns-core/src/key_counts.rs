//! Counters that answer "certainly absent" for a key without the lock or map in front of it.

use std::sync::atomic::{AtomicU32, Ordering};

/// Fast and keyed, but chosen keys can share a result under every key: a top-bit difference in one
/// word passes through the multiply unchanged and cancels against one in the next. Fit only where a
/// collision costs a lookup and nothing more.
#[inline]
fn counter_hash(key: &[u8], keys: [u64; 2]) -> u64 {
    const M: u64 = 0x9ddf_ea08_eb38_2d69;
    let mut hash = M.wrapping_mul((key.len() as u64).wrapping_add(1) ^ keys[0]);
    let mut chunks = key.chunks_exact(8);
    for chunk in &mut chunks {
        let word = u64::from_le_bytes(chunk.try_into().expect("Eight-byte chunk"));
        hash = (hash ^ word).wrapping_mul(M);
        hash ^= keys[1];
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut tail = 0u64;
        for &byte in rem {
            tail = (tail << 8) | u64::from(byte);
        }
        hash = (hash ^ tail).wrapping_mul(M);
    }
    hash ^= keys[1].rotate_left(17);
    hash ^= hash >> 29;
    hash = hash.wrapping_mul(M);
    hash ^ (hash >> 32)
}

/// How many stored keys hash to each counter. A key whose counter is zero is certainly absent, so a
/// lookup skips the lock or map behind it. The counters are written only as keys come and go. Most
/// lookups end here, so they use `counter_hash` rather than SipHash.
pub struct KeyCounts {
    counters: Box<[AtomicU32]>,
    hash_keys: [u64; 2],
}

impl KeyCounts {
    /// `len` is rounded up to a power of two.
    pub fn new(len: usize) -> Self {
        Self {
            counters: (0..len.max(1).next_power_of_two())
                .map(|_| AtomicU32::new(0))
                .collect(),
            hash_keys: [
                u64::from_le_bytes(crate::random_array()),
                u64::from_le_bytes(crate::random_array()),
            ],
        }
    }

    #[inline]
    fn counter(&self, key: &[u8]) -> &AtomicU32 {
        let hash = counter_hash(key, self.hash_keys);
        &self.counters[hash as usize & (self.counters.len() - 1)]
    }

    #[inline]
    pub fn may_hold(&self, key: &[u8]) -> bool {
        self.counter(key).load(Ordering::Relaxed) != 0
    }

    /// Before the key can be found, so a reader that sees zero never misses a key stored earlier.
    #[inline]
    pub fn add(&self, key: &[u8]) {
        self.counter(key).fetch_add(1, Ordering::Relaxed);
    }

    /// After the key is gone.
    #[inline]
    pub fn remove(&self, key: &[u8]) {
        self.counter(key).fetch_sub(1, Ordering::Relaxed);
    }

    /// Keys counted, summed over every counter.
    pub fn total(&self) -> u32 {
        self.counters
            .iter()
            .map(|counter| counter.load(Ordering::Relaxed))
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::KeyCounts;

    #[test]
    fn a_key_is_held_until_its_last_count_goes() {
        let counts = KeyCounts::new(64);
        assert!(!counts.may_hold(b"a"));
        counts.add(b"a");
        counts.add(b"a");
        counts.remove(b"a");
        assert!(
            counts.may_hold(b"a"),
            "한 번 더 들어간 키가 남아 있어야 합니다"
        );
        counts.remove(b"a");
        assert!(!counts.may_hold(b"a"));
        assert_eq!(counts.total(), 0);
    }
}
