use super::*;
use crate::raft::testing;

#[test]
fn a_change_is_read_whole_or_not_at_all() {
    let part = |term, index, more, data: &str| LogEntry {
        kind: if more { Kind::Part } else { Kind::End },
        ..testing::entry(term, index, data.into())
    };
    let entries = [
        part(1, 1, false, "one"),
        part(1, 2, true, "lost "),
        part(1, 3, true, "with its leader"),
        part(2, 4, true, "in "),
        part(2, 5, true, "three "),
        part(2, 6, false, "parts"),
        part(2, 7, false, ""),
        part(2, 8, true, "still coming"),
    ];
    let read = |count: usize| {
        changes(&entries[..count])
            .map(|change| (change.index, String::from_utf8(change.data.into()).unwrap()))
            .collect::<Vec<_>>()
    };
    let whole = [(1, "one"), (6, "in three parts"), (7, "")].map(|(at, text)| (at, text.into()));
    for (count, expected) in [(0, 0), (1, 1), (3, 1), (5, 1), (6, 2), (7, 3), (8, 3)] {
        assert_eq!(read(count), whole[..expected], "{count}개까지");
    }
}

#[test]
fn the_byte_count_and_the_durable_length_follow_the_entries() {
    let entry = |index: u64| testing::entry(1, index, vec![0; index as usize]);
    let mut log = Log::stored((1..=4).map(entry).collect());
    let expected = |lengths: usize, count: usize| lengths + count * size_of::<LogEntry>();
    assert_eq!((log.bytes(), log.durable()), (expected(10, 4), 4));
    log.push(entry(5));
    assert_eq!((log.bytes(), log.durable()), (expected(15, 5), 4));
    log.truncate(3);
    assert_eq!((log.bytes(), log.durable()), (expected(6, 3), 3));
    log.push(entry(4));
    log.set_durable();
    log.drop_covered(2);
    assert_eq!((log.bytes(), log.durable()), (expected(7, 2), 0));
    assert_eq!(
        log.iter().map(|entry| entry.index).collect::<Vec<_>>(),
        [3, 4]
    );
}
