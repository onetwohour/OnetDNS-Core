use super::*;

impl StreamRanges {
    pub(crate) fn ranges(&self, kind: usize) -> Vec<(u64, u64)> {
        self.0[kind]
            .iter()
            .map(|(&low, &high)| (low, high))
            .collect()
    }
}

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
