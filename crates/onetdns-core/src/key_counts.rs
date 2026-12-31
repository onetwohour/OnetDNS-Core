use std::sync::atomic::{AtomicU32, Ordering};

/// Chosen keys can collide under every key, so only where that costs a mere lookup.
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

/// A key whose counter is zero is certainly absent.
pub struct KeyCounts {
    counters: Box<[AtomicU32]>,
    hash_keys: [u64; 2],
}

impl KeyCounts {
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

    pub fn bytes(&self) -> usize {
        size_of_val(&*self.counters)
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

    /// Call before the key can be found, or a reader could miss it.
    #[inline]
    pub fn add(&self, key: &[u8]) {
        self.counter(key).fetch_add(1, Ordering::Relaxed);
    }

    /// Call after the key is gone.
    #[inline]
    pub fn remove(&self, key: &[u8]) {
        self.counter(key).fetch_sub(1, Ordering::Relaxed);
    }

    pub fn total(&self) -> u32 {
        self.counters
            .iter()
            .map(|counter| counter.load(Ordering::Relaxed))
            .sum()
    }
}

#[cfg(test)]
#[path = "../tests/unit/key_counts.rs"]
mod tests;
