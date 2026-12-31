use super::*;
use crate::querylog::testing::batch;
use std::sync::atomic::Ordering;

impl RecentLog {
    pub(crate) fn len(&self) -> usize {
        self.len
    }
}

fn room() -> Arc<Budget> {
    Arc::new(Budget::new(usize::MAX))
}

fn ids(log: &RecentLog) -> Vec<u64> {
    let ids: Vec<u64> = log.iter().map(|(id, _)| id).collect();
    for (id, record) in log.iter() {
        assert_eq!(record.ts_us(), id, "ID와 레코드가 어긋났다");
    }
    assert_eq!(ids.len(), log.len(), "센 수와 읽은 수가 다르다");
    ids
}

#[test]
fn trimming_cuts_inside_and_across_chunks() {
    let mut log = RecentLog::default();
    log.push(1, &batch(1, 4), 4);
    log.push(10, &batch(10, 3), 3);
    assert_eq!(ids(&log), [1, 2, 3, 4, 10, 11, 12]);
    log.trim(5, 0);
    assert_eq!(ids(&log), [3, 4, 10, 11, 12]);
    assert_eq!(log.first_id(), Some(3));
    log.trim(2, 0);
    assert_eq!(ids(&log), [11, 12]);
    log.trim(5, 12);
    assert_eq!(ids(&log), [12], "보존 기간이 지난 레코드가 남았다");
    log.clear();
    assert_eq!(log.len(), 0);
    assert_eq!(log.first_id(), None);
    assert_eq!(log.next_id(), 13, "비운 뒤에도 ID는 이어져야 한다");
}

#[test]
fn long_records_count_by_their_size_too() {
    let mut log = RecentLog::default();
    let long = "r".repeat(60_000);
    for id in 1..=20 {
        let mut bytes = Vec::new();
        let diag = crate::querylog::EventDiag {
            rule: &long,
            ..Default::default()
        };
        record::encode(
            &mut bytes,
            &record::Entry {
                ts_us: id,
                latency_us: 0,
                transport: onetdns_core::Transport::Do53Udp,
                action: crate::metrics::Action::Blocked,
                client: "192.0.2.1".parse().unwrap(),
                qname: None,
                qtype: None,
                stat: false,
                diag: &diag,
            },
        );
        log.push(id, &bytes, 1);
        log.trim(100, 0);
    }
    assert_eq!(ids(&log), [19, 20]);
    log.push(21, &batch(21, 100), 100);
    log.trim(100, 0);
    assert_eq!(log.len(), 100, "짧은 레코드는 수로만 센다");
}

#[test]
fn reading_backwards_gives_the_same_records() {
    let mut log = RecentLog::default();
    log.push(1, &batch(1, 4), 4);
    log.push(10, &batch(10, 3), 3);
    log.trim(5, 0);
    let mut backwards: Vec<u64> = log.newest_first().map(|(id, _)| id).collect();
    backwards.reverse();
    assert_eq!(backwards, ids(&log));
}

#[test]
fn contiguous_pushes_share_a_chunk() {
    let mut log = RecentLog::default();
    log.push(1, &batch(1, 2), 2);
    log.push(3, &batch(3, 2), 2);
    assert_eq!(log.chunks.len(), 1);
    assert_eq!(ids(&log), [1, 2, 3, 4]);
}

#[test]
fn reading_from_a_position_skips_what_is_before_it() {
    let mut log = RecentLog::default();
    log.push(1, &batch(1, 4), 4);
    log.push(10, &batch(10, 3), 3);
    log.push(20, &batch(20, 2), 2);
    log.trim(8, 0);
    let all: Vec<u64> = log.iter().map(|(id, _)| id).collect();
    assert_eq!(all, [2, 3, 4, 10, 11, 12, 20, 21]);
    for index in 0..=all.len() + 1 {
        let from: Vec<u64> = log.iter_from(index).map(|(id, _)| id).collect();
        assert_eq!(from, all[index.min(all.len())..], "위치 {index}");
    }
    for id in 0..25 {
        let after: Vec<u64> = log
            .iter_from(log.index_after(id))
            .map(|(id, _)| id)
            .collect();
        let expected: Vec<u64> = all.iter().copied().filter(|kept| *kept > id).collect();
        assert_eq!(after, expected, "ID {id} 다음");
    }
}

#[test]
fn appending_keeps_only_what_the_other_log_kept() {
    let mut theirs = RecentLog::default();
    theirs.push(1, &batch(1, 3), 3);
    let mut ours = RecentLog::default();
    ours.push(1, &batch(1, 4), 4);
    ours.trim(2, 0);
    ours.shift_ids(3);
    assert_eq!(ours.iter().map(|(id, _)| id).collect::<Vec<_>>(), [6, 7]);
    theirs.append(ours);
    assert_eq!(theirs.len(), 5);
    assert_eq!(theirs.next_id(), 8);
    assert_eq!(
        theirs.iter().map(|(id, _)| id).collect::<Vec<_>>(),
        [1, 2, 3, 6, 7]
    );
    assert_eq!(
        theirs
            .iter()
            .map(|(_, record)| record.ts_us())
            .collect::<Vec<_>>(),
        [1, 2, 3, 3, 4]
    );
    assert!(
        !theirs.lost_for(1, theirs.next_id()),
        "남아 있는 앞부분을 잃었다고 했다"
    );
    assert!(theirs.lost_for(4, 4), "우리 쪽에서 잘린 레코드를 잊었다");
}

#[test]
fn evictions_tell_readers_what_they_missed() {
    let mut log = RecentLog::default();
    log.push(1, &batch(1, 4), 4);
    log.trim(3, 0);
    assert!(log.lost_for(1, 5));
    assert!(!log.lost_for(2, 5));
    assert!(log.holds_from(2));
    assert!(!log.holds_from(1));
    log.advance_to(10);
    assert!(!log.lost_for(5, 5), "건너뛴 ID를 잃은 레코드로 셌다");
    assert!(!log.holds_from(4), "기록이 없는 ID를 링이 가졌다고 했다");
    log.push(10, &batch(10, 2), 2);
    log.skip_dropped(15);
    assert_eq!(log.next_id(), 15);
    assert!(log.lost_for(12, 12), "구독 중에 버린 레코드를 잊었다");
    assert!(
        !log.lost_for(2, 15),
        "구독 전에 버린 레코드 때문에 남은 앞부분을 잃었다고 했다"
    );
    log.clear();
    assert!(log.lost_for(11, 15), "비운 레코드를 잊었다");
    assert!(!log.lost_for(15, 15));
    assert!(log.holds_from(15));
}

#[test]
fn renumbering_and_appending_keep_what_was_dropped() {
    let mut ours = RecentLog::default();
    ours.push(1, &batch(1, 2), 2);
    ours.skip_dropped(5);
    ours.push(5, &batch(5, 1), 1);
    ours.shift_ids(10);
    assert!(ours.lost_for(13, 13), "번호를 옮기며 버린 레코드를 잊었다");
    let mut empty = RecentLog::default();
    empty.append(ours);
    assert!(
        empty.lost_for(13, 13),
        "빈 기록에 붙이며 버린 레코드를 잊었다"
    );
    assert!(!empty.lost_for(11, 15));
}

#[test]
fn masking_reaches_every_kept_record() {
    let metrics = Arc::new(Metrics::default());
    let mut log = RecentLog::default();
    log.hold_from(1, &metrics, &room());
    log.push(1, &batch(1, 3), 3);
    log.trim(1, 0);
    log.mask(AnonymizePrefixes { v4: 24, v6: 48 });
    let mut clients = Vec::new();
    log.release(1, |_, record| clients.push(record.client().to_string()));
    assert_eq!(
        clients, ["192.0.2.0"; 3],
        "들고 있는 레코드까지 마스킹하지 않았다"
    );
}

fn released(log: &mut RecentLog, base: u64) -> Vec<u64> {
    let mut ids = Vec::new();
    log.release(base, |id, _| ids.push(id));
    ids
}

#[test]
fn a_hold_keeps_for_the_store_what_trimming_drops() {
    let metrics = Arc::new(Metrics::default());
    let mut log = RecentLog::default();
    log.push(1, &batch(1, 2), 2);
    log.hold_from(2, &metrics, &room());
    log.push(5, &batch(5, 2), 2);
    log.push(9, &batch(9, 2), 2);
    log.trim(1, 0);
    assert_eq!(ids(&log), [10], "읽는 쪽에 링 밖의 레코드가 보였다");
    assert_eq!(log.evicted_below(), 10);
    assert_eq!(
        released(&mut log, 2),
        [2, 5, 6, 9, 10],
        "저장소에 없는 레코드를 ID 순서대로 넘기지 않았다"
    );
    assert!(!log.holding());
    log.push(11, &batch(11, 1), 1);
    log.trim(1, 0);
    assert_eq!(
        released(&mut log, 1),
        [11],
        "보관이 끝났는데 트림한 레코드를 들고 있다"
    );
}

#[test]
fn a_hold_keeps_its_order_behind_older_records() {
    let metrics = Arc::new(Metrics::default());
    let mut ours = RecentLog::default();
    ours.hold_from(1, &metrics, &room());
    ours.push(1, &batch(1, 4), 4);
    ours.trim(1, 0);
    ours.shift_ids(3);
    let mut log = RecentLog::default();
    log.push(1, &batch(1, 3), 3);
    log.append(ours);
    log.trim(2, 0);
    assert_eq!(
        released(&mut log, 3),
        [3, 4, 5, 6, 7],
        "링에 남은 이전 레코드와 들고 있던 레코드의 순서가 어긋났다"
    );
}

#[test]
fn a_hold_drops_its_oldest_past_its_share() {
    let metrics = Arc::new(Metrics::default());
    let dropped = || metrics.dropped_store_events.load(Ordering::Relaxed);
    let budget = Arc::new(Budget::new(4 * CHUNK_TARGET));
    let mut log = RecentLog::default();
    log.hold_from(1, &metrics, &budget);
    let records = batch(1, 1000);
    let mut next = 1;
    while dropped() == 0 {
        log.push(next, &records, 1000);
        log.trim(1, 0);
        next += 1000;
        assert!(budget.used() <= budget.limit(), "몫보다 많이 들고 있다");
    }
    let (mut kept, mut kept_bytes) = (Vec::new(), 0);
    log.release(1, |id, record| {
        kept.push(id);
        kept_bytes += record.bytes().len();
    });
    assert!(
        kept_bytes > budget.limit() - CHUNK_TARGET,
        "몫이 남았는데 레코드를 버렸다: {kept_bytes}바이트만 남았다"
    );
    assert_eq!(
        kept.first(),
        Some(&(dropped() + 1)),
        "가장 오래된 레코드부터 버리지 않았다"
    );
    assert_eq!(kept.last(), Some(&(next - 1)));
    assert!(
        kept.windows(2).all(|pair| pair[1] == pair[0] + 1),
        "남긴 레코드 사이가 비었다"
    );
    assert_eq!(
        budget.used(),
        0,
        "저장소에 넘긴 레코드가 몫을 돌려주지 않았다"
    );
}

#[test]
fn clearing_drops_what_is_held_and_keeps_holding() {
    let metrics = Arc::new(Metrics::default());
    let budget = room();
    let mut log = RecentLog::default();
    log.hold_from(1, &metrics, &budget);
    log.push(1, &batch(1, 3), 3);
    log.trim(1, 0);
    log.clear();
    assert_eq!(budget.used(), 0, "지운 레코드가 몫을 돌려주지 않았다");
    log.push(4, &batch(4, 2), 2);
    log.trim(1, 0);
    assert_eq!(
        released(&mut log, 1),
        [4, 5],
        "지운 레코드를 저장소에 넘겼다"
    );
}
