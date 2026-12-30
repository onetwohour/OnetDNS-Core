//! The HPACK dynamic table (RFC 7541).

use std::collections::VecDeque;

use crate::reserve_within;

/// What HTTP/2 and HTTP/3 add to a field's name and value when they count its size.
pub(crate) const ENTRY_OVERHEAD: usize = 32;

/// The size an entry of `len` name and value bytes counts for.
pub(crate) const fn entry_size(len: usize) -> usize {
    len + ENTRY_OVERHEAD
}

/// Entries back to back in one buffer, oldest first, each a name then a value. Adding an entry
/// allocates nothing once the buffer has grown, and the buffer grows to at most `limit` bytes, the
/// largest size the table may be given.
pub(crate) struct Table {
    bytes: Vec<u8>,
    /// Where the oldest entry starts in `bytes`; eviction moves it forward.
    head: usize,
    /// Where each entry's name and value end in `bytes`, oldest first.
    ends: VecDeque<(usize, usize)>,
    /// The size as the protocols count it.
    size: usize,
    limit: usize,
}

impl Table {
    pub(crate) fn new(limit: usize) -> Self {
        Table {
            bytes: Vec::new(),
            head: 0,
            ends: VecDeque::new(),
            size: 0,
            limit,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.ends.len()
    }

    /// Entry `index`, counted from the oldest.
    pub(crate) fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        let &(name_end, value_end) = self.ends.get(index)?;
        let start = index
            .checked_sub(1)
            .map_or(self.head, |before| self.ends[before].1);
        Some((
            &self.bytes[start..name_end],
            &self.bytes[name_end..value_end],
        ))
    }

    /// Evicts the oldest entries until the size is at most `size`.
    pub(crate) fn evict_to(&mut self, size: usize) {
        while self.size > size {
            let Some((_, end)) = self.ends.pop_front() else {
                break;
            };
            self.size -= entry_size(end - self.head);
            self.head = end;
        }
    }

    /// Adds an entry as the newest. The caller evicts first, so the size stays within the limit.
    pub(crate) fn push(&mut self, name: &[u8], value: &[u8]) {
        let len = name.len() + value.len();
        if self.bytes.len() + len > self.limit {
            self.compact();
        }
        let end = self.bytes.len() + len;
        reserve_within(&mut self.bytes, end, self.limit);
        self.bytes.extend_from_slice(name);
        let name_end = self.bytes.len();
        self.bytes.extend_from_slice(value);
        self.ends.push_back((name_end, self.bytes.len()));
        self.size += entry_size(len);
    }

    /// Moves the entries to the start of the buffer, over the evicted bytes before them.
    fn compact(&mut self) {
        self.bytes.drain(..self.head);
        for (name_end, value_end) in &mut self.ends {
            *name_end -= self.head;
            *value_end -= self.head;
        }
        self.head = 0;
    }
}

#[cfg(test)]
#[path = "../tests/unit/table.rs"]
mod tests;
