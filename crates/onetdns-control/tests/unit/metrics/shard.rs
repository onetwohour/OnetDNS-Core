use super::*;
use std::net::IpAddr;
use std::sync::Arc;

use onetdns_core::memory::Budget;
use onetdns_core::Transport;
use onetdns_proto::{Name, RecordType};

use crate::metrics::Action;
use crate::querylog::record::{self, Entry, EventDiag};

impl Shard {
    pub(crate) fn holds_records(&self) -> bool {
        let state = self.state.lock_recover();
        !state.log.is_empty() || !state.stat.is_empty()
    }
}

#[test]
/// A graph bin's hit rate comes from the growth between two reads, which must not pass 100%
/// however the reads fall between the counts.
fn hits_never_grow_more_than_lookups_between_reads() {
    const HITS: usize = 200_000;
    let shards = Shards::default();
    let hit = Tally {
        cache: (1, 1),
        ..Tally::bare(Transport::Do53Udp, Action::Resolved)
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..HITS {
                shards.push(&[], &hit, false, true).unwrap();
            }
        });
        let mut last = shards.totals();
        while last.cache_hits < HITS as u64 {
            let now = shards.totals();
            assert!(
                now.cache_hits - last.cache_hits <= now.cache_lookups - last.cache_lookups,
                "적중이 조회보다 많이 늘었다"
            );
            last = now;
        }
    });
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

#[test]
/// A record the share cannot make room for is dropped; the totals still count it.
fn a_record_the_share_cannot_pay_for_is_dropped_but_counted() {
    let record = vec![0u8; 1000];
    let resolved = Tally::bare(Transport::Do53Udp, Action::Resolved);
    let budget = Arc::new(Budget::new(4 * record.len()));
    let share = Share::new(budget.clone());
    let mut state = ShardState::default();
    assert_eq!(
        state.push(&record, &resolved, (true, true), &share),
        Ok(true),
        "빈 샤드에 들어간 첫 레코드는 수집기를 깨워야 한다"
    );
    assert_eq!(
        state.push(&record, &resolved, (false, true), &share),
        Ok(false)
    );
    let mut accepted = 2;
    while state.push(&record, &resolved, (true, true), &share).is_ok() {
        accepted += 1;
    }
    assert_eq!(
        share.held(),
        state.log.capacity() + state.stat.capacity(),
        "몫이 버퍼가 쥔 만큼 치르지 않습니다"
    );
    assert!(budget.used() <= budget.limit());
    assert_eq!(state.log_count as usize, accepted - 1);
    assert_eq!(
        state.counted.total,
        accepted as u64 + 1,
        "버린 레코드도 세야 한다"
    );
    assert_eq!(
        state.push(&record, &resolved, (true, false), &share),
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
