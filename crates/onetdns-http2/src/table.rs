use std::collections::VecDeque;

use crate::reserve_within;

/// What HTTP/2 and HTTP/3 add to a field when they count its size.
pub(crate) const ENTRY_OVERHEAD: usize = 32;

pub(crate) const fn entry_size(len: usize) -> usize {
    len + ENTRY_OVERHEAD
}

/// One buffer, so adding an entry allocates nothing once it has grown.
pub(crate) struct Table {
    bytes: Vec<u8>,
    ends: VecDeque<(u16, u16)>,
    head: u16,
    limit: u16,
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

    pub(crate) fn retained_bytes(&self) -> usize {
        self.bytes.capacity() + self.ends.capacity() * size_of::<(u16, u16)>()
    }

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

    pub(crate) fn evict_to(&mut self, size: usize) {
        while self.size > size {
            let Some((_, end)) = self.ends.pop_front() else {
                break;
            };
            self.size -= entry_size(usize::from(end - self.head));
            self.head = end;
        }
    }

    /// The caller evicts first.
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
        let name_end = end - value.len();
        self.ends.push_back((name_end as u16, end as u16));
        self.size += entry_size(len);
    }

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
