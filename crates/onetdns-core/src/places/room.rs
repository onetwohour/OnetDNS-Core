use std::sync::atomic::{AtomicUsize, Ordering};

use crate::memory::queue_room;

#[derive(Debug)]
pub struct Pool {
    whole: fn() -> usize,
    taken: AtomicUsize,
}

impl Pool {
    pub const fn new(whole: fn() -> usize) -> Self {
        Self {
            whole,
            taken: AtomicUsize::new(0),
        }
    }

    pub(crate) fn taken(&self) -> usize {
        self.taken.load(Ordering::Relaxed)
    }
}

/// Grows by doubling, so few exchanges touch the count that every owner shares.
#[derive(Debug)]
pub struct Room {
    pool: &'static Pool,
    exchanges: AtomicUsize,
}

impl Room {
    pub const fn of(pool: &'static Pool) -> Self {
        Self {
            pool,
            exchanges: AtomicUsize::new(0),
        }
    }

    pub fn fits(&self, exchanges: usize) -> bool {
        let mine = self.exchanges.load(Ordering::Relaxed);
        exchanges <= mine || self.grow(mine, exchanges)
    }

    #[cold]
    fn grow(&self, mine: usize, exchanges: usize) -> bool {
        let whole = (self.pool.whole)();
        let wanted = exchanges.max(mine.saturating_mul(2));
        let grown = |taken: usize| {
            let most = whole.saturating_sub(taken.saturating_sub(mine)) / 2;
            (exchanges <= most).then(|| most.min(wanted) - mine)
        };
        let mut taken = self.pool.taken.load(Ordering::Relaxed);
        while let Some(more) = grown(taken) {
            let paid = self.pool.taken.compare_exchange_weak(
                taken,
                taken + more,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            match paid {
                Ok(_) => {
                    self.exchanges.fetch_add(more, Ordering::Relaxed);
                    return true;
                }
                Err(now) => taken = now,
            }
        }
        false
    }

    pub fn shrink(&self, exchanges: usize) {
        let mine = self.exchanges.load(Ordering::Relaxed);
        let Some(room) = queue_room(exchanges, mine) else {
            return;
        };
        let shrunk =
            self.exchanges
                .compare_exchange(mine, room, Ordering::Relaxed, Ordering::Relaxed);
        // Another thread that changed it meanwhile leaves the shrinking to the next call.
        if shrunk.is_ok() {
            self.pool.taken.fetch_sub(mine - room, Ordering::Relaxed);
        }
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        let mine = *self.exchanges.get_mut();
        self.pool.taken.fetch_sub(mine, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/places/room.rs"]
mod tests;
