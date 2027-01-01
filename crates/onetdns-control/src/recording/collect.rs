use std::sync::atomic::Ordering;
use std::sync::MutexGuard;

use onetdns_core::MutexExt;

use crate::action::Action;
use crate::anonymize::AnonymizePrefixes;
use crate::metrics::{Batch, ClientNet, TopCounters, Totals};
use crate::querylog::recent::RecentLog;
use crate::querylog::record::{flag, mask_records, RecordView};
use crate::querylog::records;
use crate::recording::stats::Stats;

impl Stats {
    pub(crate) fn collect(&self) {
        drop(self.counted());
    }

    pub(super) fn counted(&self) -> (Totals, MutexGuard<'_, TopCounters>) {
        let mut recent = self.recent.lock_recover();
        let mut top = self.top.lock_recover();
        let masked = self.anonymize.load();
        let (counted, mut taken) = self.metrics.take();
        if !taken.batches.is_empty() {
            self.unsaved.store(true, Ordering::Relaxed);
            for batch in &mut taken.batches {
                if let Some(prefixes) = masked {
                    mask_records(&mut batch.log, prefixes);
                }
                for record in records(&batch.stat) {
                    count(&record, masked, &mut top);
                }
            }
            self.take_log(&taken.batches, masked, &mut recent, &mut top);
        }
        (counted, top)
    }

    fn take_log(
        &self,
        batches: &[Batch],
        masked: Option<AnonymizePrefixes>,
        recent: &mut RecentLog,
        top: &mut TopCounters,
    ) {
        let logged: usize = batches.iter().map(|batch| batch.logged).sum();
        if logged == 0 {
            return;
        }
        let log_cap = self.log_cap.load(Ordering::Acquire);
        // A store about to open needs them all.
        let skipped = if recent.holding() {
            0
        } else {
            logged.saturating_sub(log_cap) as u64
        };
        let first_id = recent.next_id();
        let kept_from = first_id.saturating_add(skipped);
        recent.skip_dropped(kept_from);
        let disk = self.disk.lock_recover();
        let bytes = batches.iter().map(|batch| batch.log.len()).sum();
        let mut saved = disk
            .as_ref()
            .and_then(|disk| disk.append(first_id, bytes, masked));
        for (index, record) in in_time_order(batches).enumerate() {
            let id = first_id.saturating_add(index as u64);
            if record.flags() & flag::STAT != 0 {
                count(&record, masked, top);
            }
            if id >= kept_from {
                recent.push(id, record.bytes(), 1);
            }
            if let Some(saved) = &mut saved {
                saved.push(record.bytes());
            }
        }
        recent.trim(log_cap, self.cutoff_us());
    }
}

fn in_time_order(batches: &[Batch]) -> impl Iterator<Item = RecordView<'_>> {
    let mut shards: Vec<_> = batches
        .iter()
        .filter_map(|batch| {
            let mut later = records(&batch.log);
            Some((later.next()?, later))
        })
        .collect();
    std::iter::from_fn(move || {
        let firsts = shards.iter().enumerate();
        let (at, _) = firsts.min_by_key(|(_, (first, _))| first.ts_us())?;
        let (first, later) = &mut shards[at];
        match later.next() {
            Some(next) => Some(std::mem::replace(first, next)),
            None => Some(shards.swap_remove(at).0),
        }
    })
}

fn count(record: &RecordView<'_>, masked: Option<AnonymizePrefixes>, top: &mut TopCounters) {
    let mut lower = [0u8; 255];
    let client = ClientNet::of(record.client(), masked);
    let blocked = matches!(record.action(), Action::Blocked);
    top.count(&client, record.lower_name_wire(&mut lower), blocked);
}

#[cfg(test)]
#[path = "../../tests/unit/recording/collect.rs"]
mod tests;
