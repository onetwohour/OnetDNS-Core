use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use super::{settings, Budget, Holder};

const FREED_PER_BYTE_STORED: usize = 16;

#[derive(Debug)]
pub struct Leftover {
    budget: Arc<Budget>,
    wanted: AtomicU64,
}

#[derive(Debug)]
pub struct Claim {
    leftover: Arc<Leftover>,
    wanted: usize,
}

pub fn caches() -> &'static Arc<Leftover> {
    static CACHES: OnceLock<Arc<Leftover>> = OnceLock::new();
    CACHES.get_or_init(|| Leftover::of(settings().clone()))
}

pub fn unsized_caches() -> &'static Arc<Leftover> {
    static CACHES: OnceLock<Arc<Leftover>> = OnceLock::new();
    CACHES.get_or_init(|| Leftover::of(Holder::ResponseCaches.budget().clone()))
}

impl Leftover {
    pub fn of(budget: Arc<Budget>) -> Arc<Self> {
        Arc::new(Self {
            budget,
            wanted: AtomicU64::new(0),
        })
    }

    pub fn claim(self: &Arc<Self>, wanted: usize) -> Arc<Claim> {
        self.wanted.fetch_add(wanted as u64, Ordering::Relaxed);
        Arc::new(Claim {
            leftover: self.clone(),
            wanted,
        })
    }
}

impl Claim {
    pub fn room(&self, part: usize, held: usize, added: usize) -> usize {
        let freed = added.saturating_mul(FREED_PER_BYTE_STORED);
        self.allowed(part).max(held.saturating_sub(freed))
    }

    fn allowed(&self, part: usize) -> usize {
        let wanted = self.leftover.wanted.load(Ordering::Relaxed);
        let left = self.leftover.budget.unused() as u64;
        if wanted <= left {
            return part;
        }
        (part as u128 * u128::from(left) / u128::from(wanted)) as usize
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let wanted = self.wanted as u64;
        self.leftover.wanted.fetch_sub(wanted, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/memory/leftover.rs"]
mod tests;
