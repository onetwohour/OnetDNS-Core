//! Per-worker shards: the counters and record buffers a worker fills under its own lock and the
//! collector empties.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use onetdns_core::memory::Share;
use onetdns_core::MutexExt;

use super::totals::{Tally, Totals};

/// Threads take shards in turn, so no lock or counter is shared by every core.
const SHARDS: usize = 16;

/// One worker group's counters and the records waiting for the collector. Aligned so that two
/// shards never share a cache line.
#[repr(align(128))]
#[derive(Default)]
pub(super) struct Shard {
    state: Mutex<ShardState>,
}

#[derive(Default)]
struct ShardState {
    /// Kept when the collector empties the buffers.
    counted: Totals,
    /// Query log records, back to back.
    log: Vec<u8>,
    log_count: u32,
    /// Records only the top lists read, without time or tagged fields.
    stat: Vec<u8>,
}

impl ShardState {
    /// Ok: whether the shard was empty. Err: this shard's drops of the record's kind.
    fn push(
        &mut self,
        record: &[u8],
        tally: &Tally,
        (log, stat): (bool, bool),
        share: &Share,
    ) -> Result<bool, u64> {
        if stat {
            self.counted.count(tally);
        }
        let was_empty = self.log.is_empty() && self.stat.is_empty();
        let (buffer, dropped) = if log {
            (&mut self.log, &mut self.counted.dropped_log_events)
        } else {
            (&mut self.stat, &mut self.counted.dropped_stat_events)
        };
        if !share.reserve(buffer, record.len(), usize::MAX) {
            *dropped = dropped.saturating_add(1);
            return Err(*dropped);
        }
        buffer.extend_from_slice(record);
        if log {
            self.log_count += 1;
        }
        Ok(was_empty)
    }
}

impl Shard {
    /// Swaps the record buffers with `spare`, so neither side allocates again, and returns how many
    /// query log records they held. None when the shard held no records. With `cut`, adds what the
    /// shard counted, the queries of those records and of every one before.
    pub(super) fn take(
        &self,
        spare: &mut (Vec<u8>, Vec<u8>),
        cut: Option<&mut Totals>,
    ) -> Option<usize> {
        let mut state = self.state.lock_recover();
        if let Some(cut) = cut {
            cut.add(state.counted);
        }
        if state.log.is_empty() && state.stat.is_empty() {
            return None;
        }
        std::mem::swap(&mut state.log, &mut spare.0);
        std::mem::swap(&mut state.stat, &mut spare.1);
        Some(std::mem::take(&mut state.log_count) as usize)
    }

    fn totals(&self) -> Totals {
        self.state.lock_recover().counted
    }

    #[cfg(test)]
    pub(super) fn holds_records(&self) -> bool {
        let state = self.state.lock_recover();
        !state.log.is_empty() || !state.stat.is_empty()
    }
}

pub(super) struct Shards {
    shards: Box<[Shard]>,
    /// Pays for the shards' buffers and the collector's spare.
    share: Share,
}

impl Default for Shards {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Shard::default()).collect(),
            share: Share::new(crate::querylog::writer::waiting()),
        }
    }
}

impl Shards {
    /// The calling thread's shard.
    pub(super) fn current(&self) -> &Shard {
        &self.shards[shard_index()]
    }

    /// [`ShardState::push`] into the calling thread's shard, under its lock.
    pub(super) fn push(
        &self,
        record: &[u8],
        tally: &Tally,
        log: bool,
        stat: bool,
    ) -> Result<bool, u64> {
        let mut state = self.current().state.lock_recover();
        state.push(record, tally, (log, stat), &self.share)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Shard> {
        self.shards.iter()
    }

    /// What every shard counted.
    pub(super) fn totals(&self) -> Totals {
        let mut totals = Totals::default();
        for shard in self.iter() {
            totals.add(shard.totals());
        }
        totals
    }
}

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Assigned on first use and kept.
    static SHARD: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

fn shard_index() -> usize {
    SHARD.with(|cell| match cell.get() {
        Some(index) => index,
        None => {
            let index = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % SHARDS;
            cell.set(Some(index));
            index
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::sync::Arc;

    use onetdns_core::memory::Budget;
    use onetdns_core::Transport;
    use onetdns_proto::{Name, RecordType};

    use crate::metrics::Action;
    use crate::querylog::record::{self, Entry, EventDiag};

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
}
