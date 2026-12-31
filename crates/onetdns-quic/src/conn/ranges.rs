use std::collections::BTreeMap;

use super::memory::btree_retained_bytes;

/// The kind bits go on top, so the numbers of one kind follow one another.
pub(super) fn by_kind(id: u64) -> u64 {
    id.rotate_right(2)
}

/// The peer picks which IDs it leaves out, so a lookup must not walk the ranges.
#[derive(Default)]
pub(super) struct StreamRanges {
    below: [u64; 4],
    /// IDs stay under 2^62, so no range joins another kind's.
    beyond: BTreeMap<u64, u64>,
}

impl StreamRanges {
    pub(super) fn contains(&self, id: u64) -> bool {
        let at = by_kind(id);
        id >> 2 < self.below[(id & 0x03) as usize]
            || self
                .beyond
                .range(..=at)
                .next_back()
                .is_some_and(|(_, &last)| at <= last)
    }

    pub(super) fn insert(&mut self, id: u64) {
        if self.contains(id) {
            return;
        }
        let at = by_kind(id);
        let last = self.beyond.remove(&(at + 1)).unwrap_or(at);
        let below = &mut self.below[(id & 0x03) as usize];
        if id >> 2 == *below {
            *below += last - at + 1;
            if self.beyond.is_empty() {
                // An emptied tree keeps its root node.
                self.beyond = BTreeMap::new();
            }
            return;
        }
        match self.beyond.range_mut(..at).next_back() {
            Some((_, before)) if *before + 1 == at => *before = last,
            _ => {
                self.beyond.insert(at, last);
            }
        }
    }

    pub(super) fn retained_bytes(&self) -> usize {
        btree_retained_bytes::<u64, u64>(self.beyond.len())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/ranges.rs"]
mod tests;
