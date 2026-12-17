//! Sets of stream IDs, as ranges of stream numbers for each of the four stream types.

use std::collections::BTreeMap;
use std::mem::size_of;

use super::memory::btree_retained_bytes;
use crate::frame::Frame;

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

    /// Whether `frame` is a STREAM frame of a stream in the set.
    pub(super) fn has_stream_of(&self, frame: &Frame) -> bool {
        matches!(frame, Frame::Stream { id, .. } if self.contains(*id))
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
            .map(|ranges| btree_retained_bytes(ranges.len(), size_of::<(u64, u64)>()))
            .sum()
    }

    #[cfg(test)]
    pub(super) fn ranges(&self, kind: usize) -> Vec<(u64, u64)> {
        self.0[kind]
            .iter()
            .map(|(&low, &high)| (low, high))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_merge_into_ranges_whatever_the_order() {
        let mut ranges = StreamRanges::default();
        for number in [5u64, 1, 3, 2, 4, 9, 7] {
            ranges.insert(number << 2 | 1);
        }
        assert_eq!(ranges.ranges(1), vec![(1, 5), (7, 7), (9, 9)]);
        ranges.insert(8 << 2 | 1);
        assert_eq!(ranges.ranges(1), vec![(1, 5), (7, 9)]);
        ranges.insert(3 << 2 | 1);
        assert_eq!(ranges.ranges(1), vec![(1, 5), (7, 9)]);
        assert!(ranges.ranges(0).is_empty());
        for number in 0..12u64 {
            assert_eq!(
                ranges.contains(number << 2 | 1),
                (1..=5).contains(&number) || (7..=9).contains(&number),
                "번호 {number}"
            );
            assert!(!ranges.contains(number << 2));
        }
    }

    #[test]
    fn the_largest_stream_number_fits() {
        let mut ranges = StreamRanges::default();
        let largest = (1u64 << 62) - 1;
        ranges.insert(largest);
        ranges.insert(largest - 4);
        assert!(ranges.contains(largest) && ranges.contains(largest - 4));
        assert_eq!(ranges.ranges(3), vec![((largest >> 2) - 1, largest >> 2)]);
    }
}
