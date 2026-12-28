//! Per-rule hit counts: one for each regex or rewrite rule, and those kept beside a domain set
//! only when they are asked for.

use std::collections::HashMap;
use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::compact::CompactDomainMap;
use crate::table::DomainTable;

#[derive(Debug, Default)]
/// Per-rule hit counts; allocated only when enabled.
pub(super) struct HitCounters {
    dense: Box<[AtomicU64]>,
    /// Rebuilt only when tracking is on.
    dense_names: DenseHitNames,
    /// For names not compacted.
    sparse: HashMap<Box<str>, AtomicU64>,
}

#[derive(Debug, Default)]
struct DenseHitNames {
    text: Box<str>,
    /// Each name's start, plus the end of the last.
    offsets: Box<[u32]>,
}

impl DenseHitNames {
    /// Walks the automaton once to build the names for reports.
    fn from_compact(compact: &CompactDomainMap) -> Self {
        if compact.is_empty() {
            return Self::default();
        }
        let mut text = String::new();
        let mut offsets = Vec::with_capacity(compact.len() + 1);
        let rebuilt = compact.for_each_entry(|index, key, _| {
            debug_assert_eq!(index, offsets.len());
            offsets.push(text.len() as u32);
            text.push_str(key);
        });
        if rebuilt.is_err() || offsets.len() != compact.len() {
            return Self::default();
        }
        offsets.push(text.len() as u32);
        Self {
            text: text.into_boxed_str(),
            offsets: offsets.into_boxed_slice(),
        }
    }

    fn get(&self, index: usize) -> Option<&str> {
        let start = *self.offsets.get(index)? as usize;
        let end = *self.offsets.get(index + 1)? as usize;
        self.text.get(start..end)
    }

    fn storage_bytes(&self) -> usize {
        self.text.len() + self.offsets.len() * size_of::<u32>()
    }
}

impl HitCounters {
    pub(super) fn new(compact: &CompactDomainMap, fallback: &DomainTable) -> Self {
        let dense = std::iter::repeat_with(|| AtomicU64::new(0))
            .take(compact.len())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let sparse = fallback
            .keys()
            .map(|key| (key.into(), AtomicU64::new(0)))
            .collect();
        Self {
            dense,
            dense_names: DenseHitNames::from_compact(compact),
            sparse,
        }
    }

    pub(super) fn increment(&self, index: Option<usize>, key: &str) {
        let counter = index
            .and_then(|index| self.dense.get(index))
            .or_else(|| self.sparse.get(key));
        if let Some(counter) = counter {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn value(&self, index: Option<usize>, key: &str) -> u64 {
        index
            .and_then(|index| self.dense.get(index))
            .or_else(|| self.sparse.get(key))
            .map(|counter| counter.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub(super) fn dense_value(&self, index: usize) -> u64 {
        self.dense
            .get(index)
            .map(|counter| counter.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = (&str, u64)> + '_ {
        let dense = self
            .dense
            .iter()
            .enumerate()
            .filter_map(|(index, counter)| {
                self.dense_names
                    .get(index)
                    .map(|key| (key, counter.load(Ordering::Relaxed)))
            });
        let sparse = self
            .sparse
            .iter()
            .map(|(key, counter)| (&**key, counter.load(Ordering::Relaxed)));
        dense.chain(sparse)
    }

    pub(super) fn storage_bytes(&self) -> usize {
        self.dense.len() * size_of::<AtomicU64>()
            + self.dense_names.storage_bytes()
            + self.sparse.capacity()
                * (size_of::<Box<str>>() + size_of::<AtomicU64>() + size_of::<usize>())
            + self.sparse.keys().map(|key| key.len()).sum::<usize>()
    }
}

/// The hits of one rule. Counted only while hit tracking is on.
#[derive(Debug, Default)]
pub(super) struct HitCount(AtomicU64);

impl HitCount {
    pub(super) fn record(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
