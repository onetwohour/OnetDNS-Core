//! Sets of stream IDs, as ranges of stream numbers for each of the four stream types.

use std::collections::BTreeMap;

use super::memory::btree_retained_bytes;

/// Contiguous numbers merge into one range; an entry per ID would let a peer that opens many
/// streams drag memory along. The peer picks which IDs it leaves out, so a lookup or an insert
/// must not walk the ranges.
#[derive(Default)]
pub(super) struct StreamRanges([BTreeMap<u64, u64>; 4]);

impl StreamRanges {
    pub(super) fn contains(&self, id: u64) -> bool {
        let number = id >> 2;
        self.0[(id & 0x03) as usize]
            .range(..=number)
            .next_back()
            .is_some_and(|(_, &high)| number <= high)
    }

    pub(super) fn insert(&mut self, id: u64) {
        let number = id >> 2;
        let ranges = &mut self.0[(id & 0x03) as usize];
        let mut low = number;
        if let Some((&before_low, &before_high)) = ranges.range(..=number).next_back() {
            if number <= before_high {
                return;
            }
            if before_high + 1 == number {
                low = before_low;
            }
        }
        let high = ranges.remove(&(number + 1)).unwrap_or(number);
        ranges.insert(low, high);
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.0
            .iter()
            .map(|ranges| btree_retained_bytes::<u64, u64>(ranges.len()))
            .sum()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/ranges.rs"]
mod tests;
