use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use onetdns_core::memory::{Budget, Holder, Share};
use onetdns_core::MutexExt;

use crate::metrics::{Tally, Totals};

const SHARDS: usize = 16;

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
    log: Vec<u8>,
    log_count: u32,
    stat: Vec<u8>,
}

impl ShardState {
    /// Ok: whether the shard was empty. Err: this shard's drops of the record's kind.
    fn push(
        &mut self,
        record: &[u8],
        tally: &Tally,
        (log, stat): (bool, bool),
        share: &Share,
    ) -> Result<bool, u64> {
        if stat {
            self.counted.count(tally);
        }
        let was_empty = self.log.is_empty() && self.stat.is_empty();
        let (buffer, dropped) = if log {
            (&mut self.log, &mut self.counted.dropped_log_events)
        } else {
            (&mut self.stat, &mut self.counted.dropped_stat_events)
        };
        if !share.reserve(buffer, record.len(), usize::MAX) {
            *dropped = dropped.saturating_add(1);
            return Err(*dropped);
        }
        buffer.extend_from_slice(record);
        if log {
            self.log_count += 1;
        }
        Ok(was_empty)
    }
}

impl Shard {
    pub fn take(&self, spare: &mut (Vec<u8>, Vec<u8>), cut: Option<&mut Totals>) -> Option<usize> {
        let mut state = self.state.lock_recover();
        if let Some(cut) = cut {
            cut.add(state.counted);
        }
        if state.log.is_empty() && state.stat.is_empty() {
            return None;
        }
        std::mem::swap(&mut state.log, &mut spare.0);
        std::mem::swap(&mut state.stat, &mut spare.1);
        Some(std::mem::take(&mut state.log_count) as usize)
    }

    fn totals(&self) -> Totals {
        self.state.lock_recover().counted
    }
}

pub(super) struct Shards {
    shards: Box<[Shard]>,
    share: Share,
}

impl Default for Shards {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Shard::default()).collect(),
            share: Share::new(waiting()),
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
    ) -> Result<bool, u64> {
        let mut state = self.current().state.lock_recover();
        state.push(record, tally, (log, stat), &self.share)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Shard> {
        self.shards.iter()
    }

    pub(super) fn totals(&self) -> Totals {
        let mut totals = Totals::default();
        for shard in self.iter() {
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
