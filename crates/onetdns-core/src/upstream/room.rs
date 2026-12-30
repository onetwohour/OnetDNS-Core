//! Memory for exchanges that wait on another host.

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::admission;
use crate::memory::{queue_room, Holder};

/// The most an exchange takes while it waits: 4 KiB in this process, and the 3 KiB Linux keeps for
/// a watched UDP socket.
pub const EXCHANGE_BYTES: usize = 7 << 10;

static EXCHANGES: Pool = Pool::new(|| {
    let connections = admission::client_bytes();
    Holder::Exchanges.with_lent(Holder::OpenConnections, connections) / EXCHANGE_BYTES
});

/// Bytes that rooms keep for exchanges.
pub(crate) fn bytes() -> usize {
    EXCHANGES.taken.load(Ordering::Relaxed) * EXCHANGE_BYTES
}

/// The exchanges there is memory for, handed out to rooms.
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
}

/// One owner's part of a pool, never more than it leaves for the others. It grows by doubling, so
/// few exchanges touch the count that every owner shares.
#[derive(Debug)]
pub struct Room {
    pool: &'static Pool,
    exchanges: AtomicUsize,
}

impl Default for Room {
    fn default() -> Self {
        Self::new()
    }
}

impl Room {
    pub const fn new() -> Self {
        Self::of(&EXCHANGES)
    }

    pub const fn of(pool: &'static Pool) -> Self {
        Self {
            pool,
            exchanges: AtomicUsize::new(0),
        }
    }

    /// Whether `exchanges` fit, once it has grown for them if it may.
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

    /// Gives back what a peak left, by the rule queues shrink by.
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
#[path = "../../tests/unit/upstream/room.rs"]
mod tests;
