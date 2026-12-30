use onetdns_core::test_alloc;

use super::*;

impl StreamRanges {
    pub(crate) fn ranges(&self, kind: usize) -> Vec<(u64, u64)> {
        let below = self.below[kind];
        let first = (below > 0).then(|| (0, below - 1));
        let number = |at: u64| at.rotate_left(2) >> 2;
        let beyond = self.beyond.iter();
        let rest = beyond
            .filter(|(low, _)| low.rotate_left(2) & 0x03 == kind as u64)
            .map(|(&low, &high)| (number(low), number(high)));
        first.into_iter().chain(rest).collect()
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
/// Streams end about in order, so the common case must not cost memory for each.
fn numbers_from_zero_need_no_entry() {
    let mut ranges = StreamRanges::default();
    for number in [1u64, 0, 3, 2, 4] {
        ranges.insert(number << 2);
    }
    ranges.insert(2 << 2 | 3);
    assert_eq!(ranges.ranges(0), vec![(0, 4)]);
    assert_eq!(ranges.ranges(3), vec![(2, 2)]);
    assert_eq!(ranges.beyond.len(), 1);
    ranges.insert(3);
    ranges.insert(1 << 2 | 3);
    assert_eq!(ranges.ranges(3), vec![(0, 2)]);
    assert_eq!(ranges.retained_bytes(), 0);
}

#[test]
fn ranges_count_what_they_hold_and_give_it_back() {
    let before = test_alloc::held();
    let mut ranges = StreamRanges::default();
    for number in (1..200).step_by(2) {
        ranges.insert(number << 2);
    }
    let held = test_alloc::held() - before;
    assert!(held > 0 && held <= ranges.retained_bytes() as isize);

    for number in 0..200 {
        ranges.insert(number << 2);
    }
    assert_eq!(ranges.retained_bytes(), 0);
    assert_eq!(test_alloc::held(), before, "빈 트리가 남았습니다");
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
