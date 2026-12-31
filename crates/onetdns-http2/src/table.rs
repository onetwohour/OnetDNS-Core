use std::collections::VecDeque;

use crate::line::{Kind, Line};
use crate::reserve_within;

/// What HTTP/2 and HTTP/3 add to a field when they count its size.
pub(crate) const ENTRY_OVERHEAD: usize = 32;

pub(crate) const fn entry_size(len: usize) -> usize {
    len + ENTRY_OVERHEAD
}

/// One buffer, so adding an entry allocates nothing once it has grown.
pub(crate) struct Table {
    bytes: Vec<u8>,
    entries: VecDeque<Entry>,
    head: u16,
    limit: u16,
    size: usize,
}

struct Entry {
    name_end: u16,
    end: u16,
    kind: Kind,
}

impl Table {
    pub(crate) fn new(limit: u16) -> Self {
        Table {
            bytes: Vec::new(),
            entries: VecDeque::new(),
            head: 0,
            limit,
            size: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn limit(&self) -> usize {
        usize::from(self.limit)
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        self.bytes.capacity() + self.entries.capacity() * size_of::<Entry>()
    }

    pub(crate) fn get(&self, index: usize) -> Option<Line<'_>> {
        let entry = self.entries.get(index)?;
        let before = index.checked_sub(1);
        let start = before.map_or(self.head, |before| self.entries[before].end);
        let [start, name_end, end] = [start, entry.name_end, entry.end].map(usize::from);
        Some(Line {
            kind: entry.kind,
            name: &self.bytes[start..name_end],
            value: &self.bytes[name_end..end],
        })
    }

    pub(crate) fn evict_to(&mut self, size: usize) {
        while self.size > size {
            let Some(Entry { end, .. }) = self.entries.pop_front() else {
                break;
            };
            self.size -= entry_size(usize::from(end - self.head));
            self.head = end;
        }
    }

    /// The caller evicts first.
    pub(crate) fn push(&mut self, Line { kind, name, value }: Line<'_>) {
        let len = name.len() + value.len();
        if self.bytes.len() + len > self.limit() {
            self.compact();
        }
        let end = self.bytes.len() + len;
        let limit = self.limit();
        reserve_within(&mut self.bytes, end, limit);
        self.bytes.extend_from_slice(name);
        self.bytes.extend_from_slice(value);
        self.entries.push_back(Entry {
            name_end: (end - value.len()) as u16,
            end: end as u16,
            kind,
        });
        self.size += entry_size(len);
    }

    fn compact(&mut self) {
        self.bytes.drain(..usize::from(self.head));
        for entry in &mut self.entries {
            entry.name_end -= self.head;
            entry.end -= self.head;
        }
        self.head = 0;
    }
}

#[cfg(test)]
#[path = "../tests/unit/table.rs"]
mod tests;
