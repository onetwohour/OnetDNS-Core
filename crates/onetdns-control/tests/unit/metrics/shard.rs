use super::*;

use std::net::IpAddr;
use std::sync::Arc;

use onetdns_core::memory::Budget;
use onetdns_core::Transport;
use onetdns_proto::{Name, RecordType};

use crate::action::Action;
use crate::querylog::record::{self, Entry, EventDiag};

#[test]
fn hits_never_grow_more_than_lookups_between_reads() {
    const HITS: usize = 200_000;
    let shards = Shards::default();
    let hit = Tally {
        cache: (1, 1),
        ..Tally::bare(Transport::Do53Udp, Action::Resolved)
    };
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for _ in 0..HITS {
                shards.push(&[], &hit, false, true).unwrap();
            }
        });
        let mut last = shards.totals();
        while !writer.is_finished() {
            let now = shards.totals();
            assert!(
                now.cache_hits - last.cache_hits <= now.cache_lookups - last.cache_lookups,
                "적중이 조회보다 많이 늘었다"
            );
            last = now;
        }
    });
    assert_eq!(shards.totals().cache_hits, HITS as u64);
}

#[test]
fn shards_stay_small_and_apart() {
    assert_eq!(
        std::mem::align_of::<Shard>(),
        128,
        "샤드가 캐시 라인을 나눠 쓴다"
    );
    let mut encoded = Vec::new();
    let name = Name::from_str("a-rather-long-label.example.com").unwrap();
    record::encode(
        &mut encoded,
        &Entry {
            ts_us: 0,
            latency_us: 0,
            transport: Transport::Do53Udp,
            action: Action::Resolved,
            client: IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            qname: Some(name.as_uncompressed_wire()),
            qtype: Some(RecordType::A),
            stat: true,
            diag: &EventDiag::default(),
        },
    );
    assert_eq!(
        encoded.len(),
        record::HEADER_LEN + name.as_uncompressed_wire().len(),
        "통계 전용 레코드에 헤더와 이름 말고 다른 것이 붙었다"
    );
}

fn resolved() -> Tally {
    Tally::bare(Transport::Do53Udp, Action::Resolved)
}

#[test]
fn a_record_the_share_cannot_pay_for_is_dropped_but_counted() {
    let record = vec![0u8; 1000];
    let pay = Payment::from(Arc::new(Budget::new(4 * record.len())));
    let mut state = ShardState::default();
    let mut accepted = 0;
    while state.push(&record, &resolved(), (true, true), &pay).is_ok() {
        accepted += 1;
    }
    assert!(accepted > 0);
    assert_eq!(
        pay.share.held(),
        state.batch.log.capacity(),
        "몫이 버퍼가 쥔 만큼 치르지 않습니다"
    );
    let budget = pay.share.budget();
    assert!(budget.used() <= budget.limit());
    assert_eq!(state.batch.logged, accepted);
    assert_eq!(
        state.counted.total,
        accepted as u64 + 1,
        "버린 레코드도 세야 한다"
    );
    assert_eq!(
        state.push(&record, &resolved(), (true, false), &pay),
        Err(2),
        "샤드가 버린 수를 세지 않는다"
    );
    assert_eq!(
        state.counted.total,
        accepted as u64 + 1,
        "통계 대상이 아니면 세지 않는다"
    );
    assert_eq!(state.counted.dropped_log_events, 2);
    assert_eq!(state.counted.dropped_stat_events, 0);
}

#[test]
fn a_batch_fills_once_in_the_room_it_got_first() {
    let record = [0u8; 100];
    let pay = Payment::from(Arc::new(Budget::new(1 << 30)));
    let mut state = ShardState::default();
    let first = state.push(&record, &resolved(), (true, true), &pay);
    assert!(first.unwrap().began);
    let room = state.batch.log.capacity();
    let mut filled = 0;
    while state.batch.log.len() + record.len() <= room {
        let pushed = state.push(&record, &resolved(), (true, true), &pay);
        let pushed = pushed.unwrap();
        assert!(!pushed.began);
        if pushed.filled {
            filled += 1;
            assert_eq!(
                state.batch.log.len(),
                BATCH_BYTES.next_multiple_of(record.len())
            );
        }
    }
    assert_eq!((filled, state.batch.log.capacity()), (1, room));

    let counted = state.push(&record, &resolved(), (false, true), &pay);
    assert_eq!(
        counted,
        Ok(Pushed::default()),
        "세기만 하는 기록이 실시간 화면을 깨웁니다"
    );
}

#[test]
fn every_shard_gets_room_for_a_batch() {
    let pay = Payment::from(Arc::new(Budget::new(SHARDS * 1024)));
    let mut states: [ShardState; SHARDS] = std::array::from_fn(|_| ShardState::default());
    for state in &mut states {
        let pushed = state.push(&[0; 100], &resolved(), (true, true), &pay);
        assert!(
            pushed.is_ok(),
            "먼저 기록한 샤드들이 메모리를 다 가져갔습니다"
        );
    }
}

#[test]
fn a_batch_that_got_less_room_still_fills() {
    let record = [0u8; 100];
    let budget = Arc::new(Budget::new(64 * 1024));
    let taken = Share::new(budget.clone());
    assert!(taken.resize(0, budget.limit()));
    let pay = Payment::from(budget);
    assert!(pay.share.resize(0, pay.batch + pay.batch / 2));
    let mut others = Vec::new();
    let (mut state, mut filled) = loop {
        let mut state = ShardState::default();
        let pushed = state.push(&record, &resolved(), (true, true), &pay);
        let pushed = pushed.expect("다른 몫이 예산을 다 쓰면 샤드가 기록을 받지 못합니다");
        if state.batch.log.capacity() < pay.batch {
            break (state, pushed.filled);
        }
        others.push(state);
    };
    while let Ok(pushed) = state.push(&record, &resolved(), (true, true), &pay) {
        filled |= pushed.filled;
    }
    assert!(!others.is_empty() && state.batch.log.len() < pay.batch);
    assert!(filled, "가득 찬 샤드가 수집기를 깨우지 않았습니다");
}

#[test]
fn what_is_taken_is_paid_for_until_it_is_dropped() {
    let shards = Shards::default();
    for log in [true, false] {
        shards.push(&[0; 100], &resolved(), log, true).unwrap();
    }
    let held = shards.pay.share.held();
    let (counted, taken) = shards.take();
    assert_eq!(counted.total, 2);
    let [batch] = &taken.batches[..] else {
        panic!(
            "한 스레드가 넣은 기록이 샤드 {}개에 있습니다",
            taken.batches.len()
        );
    };
    assert_eq!(
        (batch.log.len(), batch.logged, batch.stat.len()),
        (100, 1, 100)
    );
    assert_eq!(shards.pay.share.held(), held);
    drop(taken);
    assert_eq!(shards.pay.share.held(), 0);
    let (counted, taken) = shards.take();
    assert_eq!((counted.total, taken.batches.len()), (2, 0));
}
