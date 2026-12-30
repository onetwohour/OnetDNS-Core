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
    /// Where each entry's name and value end in `bytes`, oldest first.
    ends: VecDeque<(u16, u16)>,
    /// Where the oldest entry starts in `bytes`; eviction moves it forward.
    head: u16,
    limit: u16,
    /// The size as the protocols count it.
    size: usize,
}

impl Table {
    pub(crate) fn new(limit: u16) -> Self {
        Table {
            bytes: Vec::new(),
            ends: VecDeque::new(),
            head: 0,
            limit,
            size: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.ends.len()
    }

    pub(crate) fn limit(&self) -> usize {
        usize::from(self.limit)
    }

    /// The memory it holds, spare capacity included.
    pub(crate) fn retained_bytes(&self) -> usize {
        self.bytes.capacity() + self.ends.capacity() * size_of::<(u16, u16)>()
    }

    /// Entry `index`, counted from the oldest.
    pub(crate) fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        let &(name_end, value_end) = self.ends.get(index)?;
        let before = index.checked_sub(1);
        let start = before.map_or(self.head, |before| self.ends[before].1);
        let [start, name_end, value_end] = [start, name_end, value_end].map(usize::from);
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
            self.size -= entry_size(usize::from(end - self.head));
            self.head = end;
        }
    }

    /// Adds an entry as the newest. The caller evicts first, so the size stays within the limit.
    pub(crate) fn push(&mut self, name: &[u8], value: &[u8]) {
        let len = name.len() + value.len();
        if self.bytes.len() + len > self.limit() {
            self.compact();
        }
        let end = self.bytes.len() + len;
        let limit = self.limit();
        reserve_within(&mut self.bytes, end, limit);
        self.bytes.extend_from_slice(name);
        self.bytes.extend_from_slice(value);
        // Within `limit`.
        let name_end = end - value.len();
        self.ends.push_back((name_end as u16, end as u16));
        self.size += entry_size(len);
    }

    /// Moves the entries to the start of the buffer, over the evicted bytes before them.
    fn compact(&mut self) {
        self.bytes.drain(..usize::from(self.head));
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
