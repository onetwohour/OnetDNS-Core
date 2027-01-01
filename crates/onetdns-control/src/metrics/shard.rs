use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use onetdns_core::memory::{Budget, Holder, Share};
use onetdns_core::MutexExt;

use crate::metrics::{Tally, Totals};

const SHARDS: usize = 16;

/// Enough that waking the collector for them costs little beside saving them.
const BATCH_BYTES: usize = 32 * 1024;

/// Queries add these as fast as they arrive, and only a disk takes them.
pub(crate) fn waiting() -> Arc<Budget> {
    Holder::QueryLogWrites.budget().clone()
}

/// Aligned so that two shards never share a cache line.
#[repr(align(128))]
#[derive(Default)]
pub struct Shard {
    state: Mutex<ShardState>,
}

#[derive(Default)]
struct ShardState {
    counted: Totals,
    batch: Batch,
}

#[derive(Default)]
pub(crate) struct Batch {
    pub(crate) log: Vec<u8>,
    pub(crate) logged: usize,
    pub(crate) stat: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Pushed {
    pub(crate) began: bool,
    pub(crate) filled: bool,
}

impl ShardState {
    fn push(
        &mut self,
        record: &[u8],
        tally: &Tally,
        (log, stat): (bool, bool),
        pay: &Payment,
    ) -> Result<Pushed, u64> {
        if stat {
            self.counted.count(tally);
        }
        let (buffer, dropped) = if log {
            (&mut self.batch.log, &mut self.counted.dropped_log_events)
        } else {
            (&mut self.batch.stat, &mut self.counted.dropped_stat_events)
        };
        let before = buffer.len();
        if !pay.make_room(buffer, record.len()) {
            *dropped = dropped.saturating_add(1);
            return Err(*dropped);
        }
        buffer.extend_from_slice(record);
        let full = pay.batch.min(buffer.capacity() / 2);
        let filled = before < full && buffer.len() >= full;
        self.batch.logged += usize::from(log);
        Ok(Pushed {
            began: log && before == 0,
            filled,
        })
    }
}

impl Shard {
    fn take(&self, counted: &mut Totals) -> Option<Batch> {
        let mut state = self.state.lock_recover();
        counted.add(state.counted);
        let held = !state.batch.log.is_empty() || !state.batch.stat.is_empty();
        held.then(|| std::mem::take(&mut state.batch))
    }

    fn totals(&self) -> Totals {
        self.state.lock_recover().counted
    }
}

pub(crate) struct Taken<'a> {
    pub(crate) batches: Vec<Batch>,
    share: &'a Share,
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        let batches = self.batches.drain(..);
        let held = batches.map(|batch| batch.log.capacity() + batch.stat.capacity());
        let held = held.sum();
        self.share.resize(held, 0);
    }
}

pub(super) struct Shards {
    shards: Box<[Shard]>,
    pay: Payment,
}

struct Payment {
    share: Share,
    batch: usize,
}

impl Payment {
    fn from(budget: Arc<Budget>) -> Self {
        let batch = BATCH_BYTES.min(budget.limit() / (2 * SHARDS));
        Self {
            share: Share::new(budget),
            batch,
        }
    }

    fn make_room(&self, buffer: &mut Vec<u8>, record: usize) -> bool {
        let whole = 2 * self.batch;
        buffer.capacity() == 0 && record < whole && self.share.reserve(buffer, whole, usize::MAX)
            || self.share.reserve(buffer, record, usize::MAX)
    }
}

impl Default for Shards {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Shard::default()).collect(),
            pay: Payment::from(waiting()),
        }
    }
}

impl Shards {
    pub(super) fn current(&self) -> &Shard {
        &self.shards[shard_index()]
    }

    pub(super) fn push(
        &self,
        record: &[u8],
        tally: &Tally,
        log: bool,
        stat: bool,
    ) -> Result<Pushed, u64> {
        let mut state = self.current().state.lock_recover();
        state.push(record, tally, (log, stat), &self.pay)
    }

    pub(super) fn take(&self) -> (Totals, Taken<'_>) {
        let mut counted = Totals::default();
        let shards = self.shards.iter();
        let batches = shards
            .filter_map(|shard| shard.take(&mut counted))
            .collect();
        let share = &self.pay.share;
        (counted, Taken { batches, share })
    }

    pub(super) fn totals(&self) -> Totals {
        let mut totals = Totals::default();
        for shard in &self.shards {
            totals.add(shard.totals());
        }
        totals
    }
}

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static SHARD: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

fn shard_index() -> usize {
    SHARD.with(|cell| match cell.get() {
        Some(index) => index,
        None => {
            let index = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % SHARDS;
            cell.set(Some(index));
            index
        }
    })
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/shard.rs"]
mod tests;
