//! The dynamic table HPACK (RFC 7541) and QPACK (RFC 9204) keep.

use std::collections::VecDeque;

use crate::reserve_within;

/// What both protocols add to an entry's name and value when they count its size.
pub const ENTRY_OVERHEAD: usize = 32;

/// The size an entry of `len` name and value bytes counts for.
pub const fn entry_size(len: usize) -> usize {
    len + ENTRY_OVERHEAD
}

/// Entries back to back in one buffer, oldest first, each a name then a value. Adding an entry
/// allocates nothing once the buffer has grown, and the buffer grows to at most `limit` bytes, the
/// largest size the table may be given.
pub struct Table {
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
    pub fn new(limit: usize) -> Self {
        Table {
            bytes: Vec::new(),
            head: 0,
            ends: VecDeque::new(),
            size: 0,
            limit,
        }
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub fn size(&self) -> usize {
        self.size
    }

    /// Entry `index`, counted from the oldest.
    pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        let &(name_end, value_end) = self.ends.get(index)?;
        let start = index
            .checked_sub(1)
            .map_or(self.head, |before| self.ends[before].1);
        Some((
            &self.bytes[start..name_end],
            &self.bytes[name_end..value_end],
        ))
    }

    /// The newest entry with this name and value, counted from the oldest.
    pub fn find(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        (0..self.len())
            .rev()
            .find(|&index| self.get(index) == Some((name, value)))
    }

    /// Evicts the oldest entries until the size is at most `size`.
    pub fn evict_to(&mut self, size: usize) {
        while self.size > size {
            let Some((_, end)) = self.ends.pop_front() else {
                break;
            };
            self.size -= entry_size(end - self.head);
            self.head = end;
        }
    }

    /// Adds an entry as the newest. The caller evicts first, so the size stays within the limit.
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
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

    /// The memory the table holds, spare capacity included.
    pub fn retained_bytes(&self) -> usize {
        self.ends
            .capacity()
            .saturating_mul(std::mem::size_of::<(usize, usize)>())
            .saturating_add(self.bytes.capacity())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Entries of every size churn through the table and past the end of its buffer, and it keeps
    /// matching a list of separate entries.
    fn the_table_matches_a_list_of_separate_entries() {
        let limit = 256;
        let mut table = Table::new(limit);
        let mut model: VecDeque<(Vec<u8>, Vec<u8>)> = VecDeque::new();
        let model_size = |model: &VecDeque<(Vec<u8>, Vec<u8>)>| -> usize {
            model
                .iter()
                .map(|(n, v)| entry_size(n.len() + v.len()))
                .sum()
        };
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for step in 0..20_000u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let name = vec![b'n' + (step % 7) as u8; (seed >> 8) as usize % 40];
            let value = vec![(step % 3) as u8; (seed >> 16) as usize % 190];
            let size = entry_size(name.len() + value.len());
            let room = (seed >> 32) as usize % (limit + 1);
            if size <= room {
                table.evict_to(room - size);
                while model_size(&model) > room - size {
                    model.pop_front();
                }
                table.push(&name, &value);
                model.push_back((name, value));
            } else {
                table.evict_to(room);
                while model_size(&model) > room {
                    model.pop_front();
                }
            }

            assert_eq!(table.size(), model_size(&model));
            assert_eq!(table.len(), model.len());
            for (index, (name, value)) in model.iter().enumerate() {
                assert_eq!(table.get(index), Some((name.as_slice(), value.as_slice())));
                let newest = model.iter().rposition(|entry| entry == &model[index]);
                assert_eq!(table.find(name, value), newest);
            }
            assert_eq!(table.get(model.len()), None);
            assert!(
                table.bytes.capacity() <= limit,
                "테이블 버퍼가 한도보다 커졌습니다"
            );
        }
    }
}
