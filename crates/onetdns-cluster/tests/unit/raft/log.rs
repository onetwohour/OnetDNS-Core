use super::*;

#[test]
fn the_byte_count_and_the_durable_length_follow_the_entries() {
    let entry = |index: u64| LogEntry {
        term: 1,
        index,
        data: vec![0; index as usize],
    };
    let mut log = Log::stored((1..=4).map(entry).collect());
    assert_eq!((log.bytes(), log.durable()), (encoded_len(&log), 4));
    log.push(entry(5));
    assert_eq!((log.bytes(), log.durable()), (encoded_len(&log), 4));
    log.truncate(3);
    assert_eq!((log.bytes(), log.durable()), (encoded_len(&log), 3));
    log.push(entry(4));
    log.set_durable();
    log.drop_covered(2);
    assert_eq!((log.bytes(), log.durable()), (encoded_len(&log), 0));
    assert_eq!(
        log.iter().map(|entry| entry.index).collect::<Vec<_>>(),
        [3, 4]
    );
}
