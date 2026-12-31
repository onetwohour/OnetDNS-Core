use std::sync::atomic::{AtomicU64, Ordering};

use crate::snapshot::{slot_count, thread_slot};

/// Striped, or a flood that makes every core count would serialize them.
pub struct Counter(Box<[Stripe]>);

#[repr(align(128))]
struct Stripe(AtomicU64);

impl Default for Counter {
    fn default() -> Self {
        let stripes = (0..slot_count()).map(|_| Stripe(AtomicU64::new(0)));
        Self(stripes.collect())
    }
}

impl Counter {
    pub fn add(&self, count: u64) -> u64 {
        let stripe = &self.0[thread_slot(self.0.len())].0;
        stripe.fetch_add(count, Ordering::Relaxed) + count
    }

    /// Some at powers of two, for logging what a flood repeats.
    pub fn sampled(&self) -> Option<u64> {
        self.add(1).is_power_of_two().then(|| self.total())
    }

    pub fn total(&self) -> u64 {
        let stripes = self.0.iter();
        stripes.map(|stripe| stripe.0.load(Ordering::Relaxed)).sum()
    }
}

#[cfg(test)]
#[path = "../tests/unit/counter.rs"]
mod tests;
