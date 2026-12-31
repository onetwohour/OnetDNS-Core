use std::cmp::Ordering;
use std::collections::binary_heap::PeekMut;
use std::collections::BinaryHeap;

use super::run::{Cursor, Run};

const BATCH_BYTES: usize = 2 << 20;

pub(crate) struct KeySort<T, const NOTE: usize> {
    runs: Vec<(T, Run)>,
    runs_held: usize,
    batch: Batch<T, NOTE>,
}

struct Batch<T, const NOTE: usize> {
    mark: Option<T>,
    text: Vec<u8>,
    entries: Vec<Entry>,
}

/// Names under a few parents differ after `com.`, so the first bytes settle most comparisons.
struct Entry {
    start: u64,
    at: u32,
    len: u32,
}

impl<T, const NOTE: usize> Default for KeySort<T, NOTE> {
    fn default() -> Self {
        Self {
            runs: Vec::new(),
            runs_held: 0,
            batch: Batch::default(),
        }
    }
}

impl<T, const NOTE: usize> Default for Batch<T, NOTE> {
    fn default() -> Self {
        Self {
            mark: None,
            text: Vec::new(),
            entries: Vec::new(),
        }
    }
}

impl<T, const NOTE: usize> Batch<T, NOTE> {
    fn held(&self) -> usize {
        self.text.capacity() + self.entries.capacity() * size_of::<Entry>()
    }

    fn is_full(&self) -> bool {
        self.text.len() + self.entries.len() * size_of::<Entry>() >= BATCH_BYTES
    }

    fn push(&mut self, key: impl Iterator<Item = u8>, note: [u8; NOTE]) {
        let at = self.text.len();
        self.text.extend(key);
        let mut start = [0; 8];
        let shown = (self.text.len() - at).min(start.len());
        start[..shown].copy_from_slice(&self.text[at..at + shown]);
        self.text.extend_from_slice(&note);
        self.entries.push(Entry {
            start: u64::from_be_bytes(start),
            at: at as u32,
            len: (self.text.len() - at) as u32,
        });
    }

    fn drain(&mut self) -> Run {
        let text = &self.text;
        let whole = |entry: &Entry| &text[entry.at as usize..][..entry.len as usize];
        let key = |entry: &Entry| &text[entry.at as usize..][..entry.len as usize - NOTE];
        self.entries.sort_unstable_by(|left, right| {
            let starts = left.start.cmp(&right.start);
            let keys = starts.then_with(|| key(left).cmp(key(right)));
            keys.then(left.at.cmp(&right.at))
        });
        self.entries
            .dedup_by(|later, kept| later.start == kept.start && whole(later) == whole(kept));
        let run = Run::of(self.entries.iter().map(whole));
        self.entries.clear();
        self.text.clear();
        run
    }
}

impl<T: Copy + PartialEq, const NOTE: usize> KeySort<T, NOTE> {
    pub(crate) fn of_runs(runs: impl IntoIterator<Item = Run>, mark: T) -> Self {
        let runs: Vec<_> = runs.into_iter().map(|run| (mark, run)).collect();
        Self {
            runs_held: runs.iter().map(|(_, run)| run.held()).sum(),
            runs,
            ..Self::default()
        }
    }

    pub(crate) fn push(&mut self, mark: T, key: impl Iterator<Item = u8>, note: [u8; NOTE]) {
        if self.batch.is_full() || self.batch.mark != Some(mark) {
            self.close_batch();
            self.batch.mark = Some(mark);
        }
        self.batch.push(key, note);
    }

    fn close_batch(&mut self) {
        if let (Some(mark), false) = (self.batch.mark, self.batch.entries.is_empty()) {
            let run = self.batch.drain();
            self.runs_held += run.held();
            self.runs.push((mark, run));
        }
    }

    pub(crate) fn into_runs(mut self) -> Vec<Run> {
        self.close_batch();
        self.runs.into_iter().map(|(_, run)| run).collect()
    }

    pub(crate) fn append(&mut self, mut later: Self) {
        self.close_batch();
        later.close_batch();
        self.runs_held += later.runs_held;
        self.runs.append(&mut later.runs);
    }

    pub(crate) fn marked<U>(mut self, mark: impl Fn(T) -> U) -> KeySort<U, NOTE> {
        self.close_batch();
        let runs = self.runs.into_iter();
        KeySort {
            runs: runs.map(|(known, run)| (mark(known), run)).collect(),
            runs_held: self.runs_held,
            batch: Batch::default(),
        }
    }

    pub(crate) fn held(&self) -> usize {
        self.runs_held + self.batch.held() + self.runs.capacity() * size_of::<(T, Run)>()
    }

    pub(crate) fn merge(mut self) -> Merge<T, NOTE> {
        self.close_batch();
        let heads = self.runs.into_iter().enumerate();
        let heads = heads.filter_map(|(order, (mark, run))| {
            let mut cursor = run.into_cursor();
            cursor.advance()?;
            Some(Head {
                cursor,
                order,
                mark,
            })
        });
        Merge {
            heads: heads.collect(),
            unread: self.runs_held,
            key: Vec::new(),
        }
    }
}

pub(crate) struct Merge<T, const NOTE: usize> {
    heads: BinaryHeap<Head<T, NOTE>>,
    unread: usize,
    key: Vec<u8>,
}

impl<T: Copy, const NOTE: usize> Merge<T, NOTE> {
    pub(crate) fn unread(&self) -> usize {
        self.unread
    }

    pub(crate) fn next(&mut self, mut on_entry: impl FnMut(T, [u8; NOTE])) -> Option<&[u8]> {
        self.key.clear();
        self.key.extend_from_slice(self.heads.peek()?.entry().0);
        while let Some(mut head) = self.heads.peek_mut() {
            let (key, &note) = head.entry();
            if *key != *self.key {
                break;
            }
            on_entry(head.mark, note);
            self.unread -= head.cursor.held;
            if head.cursor.advance().is_some() {
                self.unread += head.cursor.held;
            } else {
                PeekMut::pop(head);
            }
        }
        Some(&self.key)
    }
}

struct Head<T, const NOTE: usize> {
    cursor: Cursor,
    order: usize,
    mark: T,
}

impl<T, const NOTE: usize> Head<T, NOTE> {
    fn entry(&self) -> (&[u8], &[u8; NOTE]) {
        let entry = self.cursor.name.split_last_chunk();
        entry.expect("a note ends every entry")
    }
}

impl<T, const NOTE: usize> Ord for Head<T, NOTE> {
    fn cmp(&self, other: &Self) -> Ordering {
        let keys = other.entry().0.cmp(self.entry().0);
        keys.then_with(|| other.order.cmp(&self.order))
    }
}

impl<T, const NOTE: usize> PartialOrd for Head<T, NOTE> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T, const NOTE: usize> PartialEq for Head<T, NOTE> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl<T, const NOTE: usize> Eq for Head<T, NOTE> {}

#[cfg(test)]
#[path = "../../tests/unit/names/key_sort.rs"]
mod tests;
