//! Keys share one arena, so none of millions of entries allocates on its own.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::mem::size_of;

const NONE: u32 = u32::MAX;

const DEAD: u32 = u32::MAX;

#[derive(Debug, Clone, Copy)]
struct Entry {
    start: u32,

    len: u32,
    source: u32,

    next: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Found<'a> {
    pub(crate) key: &'a str,
    pub(crate) index: usize,
    pub(crate) source: u32,
}

#[derive(Debug)]
pub(crate) struct DomainTable {
    text: String,
    entries: Vec<Entry>,
    buckets: Vec<u32>,
    hasher: RandomState,
    live: usize,

    overflowed: bool,
}

impl Default for DomainTable {
    fn default() -> Self {
        Self {
            text: String::new(),
            entries: Vec::new(),
            buckets: Vec::new(),
            hasher: RandomState::new(),
            live: 0,
            overflowed: false,
        }
    }
}

/// A truncated offset would point at the wrong key.
fn arena_fits(text_len: usize, key_len: usize, entry_count: usize) -> bool {
    text_len
        .checked_add(key_len)
        .is_some_and(|end| end <= u32::MAX as usize)
        && entry_count < NONE as usize
}

impl DomainTable {
    pub(crate) fn len(&self) -> usize {
        self.live
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.live == 0
    }

    fn slot(&self, key: &str) -> usize {
        let mut hasher = self.hasher.build_hasher();
        hasher.write(key.as_bytes());
        (hasher.finish() & (self.buckets.len() as u64 - 1)) as usize
    }

    fn key_of(&self, entry: &Entry) -> &str {
        key_in(&self.text, entry)
    }

    /// The first wins, as list order is priority.
    pub(crate) fn insert_if_absent(&mut self, key: &str, source: u32) -> bool {
        if self.buckets.is_empty() {
            self.buckets = vec![NONE; 64];
        } else if self.live >= self.buckets.len() {
            self.grow();
        }
        let slot = self.slot(key);
        let mut cursor = self.buckets[slot];
        while cursor != NONE {
            let entry = self.entries[cursor as usize];
            if entry.len != DEAD && self.key_of(&entry) == key {
                return false;
            }
            cursor = entry.next;
        }

        if !arena_fits(self.text.len(), key.len(), self.entries.len()) {
            if !self.overflowed {
                self.overflowed = true;
                onetdns_core::warn!(
                    event = "filter.rule_table_overflow",
                    "Blocklist exceeds the 32-bit index limit; later rules were not added"
                );
            }
            return false;
        }
        let start = self.text.len() as u32;
        self.text.push_str(key);
        self.entries.push(Entry {
            start,
            len: key.len() as u32,
            source,
            next: self.buckets[slot],
        });
        self.buckets[slot] = (self.entries.len() - 1) as u32;
        self.live += 1;
        true
    }

    pub(crate) fn remove(&mut self, key: &str) -> bool {
        if self.buckets.is_empty() {
            return false;
        }
        let slot = self.slot(key);
        let mut previous = NONE;
        let mut cursor = self.buckets[slot];
        while cursor != NONE {
            let entry = self.entries[cursor as usize];
            if entry.len != DEAD && self.key_of(&entry) == key {
                if previous == NONE {
                    self.buckets[slot] = entry.next;
                } else {
                    self.entries[previous as usize].next = entry.next;
                }
                self.entries[cursor as usize].len = DEAD;
                self.live -= 1;
                return true;
            }
            previous = cursor;
            cursor = entry.next;
        }
        false
    }

    pub(crate) fn find<'a>(&self, key: &'a str) -> Option<Found<'a>> {
        if self.buckets.is_empty() {
            return None;
        }
        let mut cursor = self.buckets[self.slot(key)];
        while cursor != NONE {
            let entry = &self.entries[cursor as usize];
            if entry.len != DEAD && self.key_of(entry) == key {
                return Some(Found {
                    key,
                    index: cursor as usize,
                    source: entry.source,
                });
            }
            cursor = entry.next;
        }
        None
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, u32)> + '_ {
        self.entries
            .iter()
            .filter(|entry| entry.len != DEAD)
            .map(|entry| (self.key_of(entry), entry.source))
    }

    pub(crate) fn indexed_sources(&self) -> impl Iterator<Item = (usize, u32)> + '_ {
        let live = self.entries.iter().enumerate();
        let live = live.filter(|(_, entry)| entry.len != DEAD);
        live.map(|(index, entry)| (index, entry.source))
    }

    pub(crate) fn name(&self, index: usize) -> &str {
        self.key_of(&self.entries[index])
    }

    pub(crate) fn into_sorted(
        mut self,
        order: impl Fn(&str, &str) -> std::cmp::Ordering,
    ) -> SortedDomains {
        self.buckets = Vec::new();
        let text = std::mem::take(&mut self.text);
        let mut entries = std::mem::take(&mut self.entries);
        entries.retain(|entry| entry.len != DEAD);
        entries.sort_unstable_by(|left, right| order(key_in(&text, left), key_in(&text, right)));
        SortedDomains { text, entries }
    }

    pub(crate) fn storage_bytes(&self) -> usize {
        self.text.capacity()
            + self.entries.capacity() * size_of::<Entry>()
            + self.buckets.capacity() * size_of::<u32>()
    }

    pub(crate) fn reserve(&mut self, additional: usize) {
        self.entries.reserve(additional);
        let wanted = (self.live + additional).next_power_of_two().max(64);
        if wanted > self.buckets.len() {
            self.rebuild_buckets(wanted);
        }
    }

    fn grow(&mut self) {
        let wanted = (self.buckets.len() * 2).max(64);
        self.rebuild_buckets(wanted);
    }

    fn rebuild_buckets(&mut self, len: usize) {
        self.buckets = vec![NONE; len];
        let mask = len as u64 - 1;
        for index in 0..self.entries.len() {
            if self.entries[index].len == DEAD {
                continue;
            }
            let slot = {
                let key = self.key_of(&self.entries[index]);
                let mut hasher = self.hasher.build_hasher();
                hasher.write(key.as_bytes());
                (hasher.finish() & mask) as usize
            };
            self.entries[index].next = self.buckets[slot];
            self.buckets[slot] = index as u32;
        }
    }
}

fn key_in<'a>(text: &'a str, entry: &Entry) -> &'a str {
    let start = entry.start as usize;
    &text[start..start + entry.len as usize]
}

pub(crate) struct SortedDomains {
    text: String,
    entries: Vec<Entry>,
}

impl SortedDomains {
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, u32)> + '_ {
        self.entries
            .iter()
            .map(|entry| (key_in(&self.text, entry), entry.source))
    }

    pub(crate) fn text_len(&self) -> usize {
        self.text.len()
    }

    pub(crate) fn set_source(&mut self, source: u32) {
        for entry in &mut self.entries {
            entry.source = source;
        }
    }

    pub(crate) fn into_staged(self, total_bytes: usize) -> (String, Vec<u32>) {
        let mut names = String::new();
        names.reserve_exact(total_bytes);
        let mut offsets = Vec::with_capacity(self.entries.len() + 1);
        for (name, _) in self.iter() {
            offsets.push(names.len() as u32);
            names.push_str(name);
        }
        offsets.push(names.len() as u32);
        (names, offsets)
    }
}

pub(crate) enum KeyRun {
    Parsed(SortedDomains),
    Stored { names: String, offsets: Vec<u32> },
}

impl KeyRun {
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Parsed(sorted) => sorted.len(),
            Self::Stored { offsets, .. } => offsets.len().saturating_sub(1),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn text_len(&self) -> usize {
        match self {
            Self::Parsed(sorted) => sorted.text_len(),
            Self::Stored { names, .. } => names.len(),
        }
    }

    pub(crate) fn held(&self) -> usize {
        match self {
            Self::Parsed(SortedDomains { text, entries }) => {
                text.capacity() + entries.capacity() * size_of::<Entry>()
            }
            Self::Stored { names, offsets } => {
                names.capacity() + offsets.capacity() * size_of::<u32>()
            }
        }
    }

    pub(crate) fn names(&self) -> Box<dyn Iterator<Item = &str> + '_> {
        match self {
            Self::Parsed(sorted) => Box::new(sorted.iter().map(|(name, _)| name)),
            Self::Stored { names, offsets } => Box::new(
                offsets
                    .windows(2)
                    .map(|window| &names[window[0] as usize..window[1] as usize]),
            ),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/table.rs"]
mod tests;
