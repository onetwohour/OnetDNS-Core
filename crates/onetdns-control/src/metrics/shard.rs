//! Per-worker shards: the counters and record buffers a worker fills under its own lock and the
//! collector empties.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use onetdns_core::{MutexExt, Transport};

use super::Action;

#[derive(Clone, Copy, Default)]
/// Counts accumulated under a stats slot lock instead of global atomics per query.
pub(super) struct StatCounters {
    pub(super) total: u64,
    pub(super) resolved: u64,
    pub(super) blocked: u64,
    pub(super) rewritten: u64,
    pub(super) denied: u64,
    pub(super) refused: u64,
    pub(super) throttled: u64,
    pub(super) servfail: u64,
    pub(super) by_transport: [u64; Transport::COUNT],
}

impl StatCounters {
    fn record(&mut self, transport: Transport, action: Action) {
        self.total = self.total.saturating_add(1);
        self.by_transport[transport.index()] =
            self.by_transport[transport.index()].saturating_add(1);
        let counter = match action {
            Action::Resolved => &mut self.resolved,
            Action::Blocked => &mut self.blocked,
            Action::Rewritten => &mut self.rewritten,
            Action::Denied => &mut self.denied,
            Action::Refused => &mut self.refused,
            Action::Throttled => &mut self.throttled,
            Action::ServFail => &mut self.servfail,
        };
        *counter = counter.saturating_add(1);
    }

    fn add(&mut self, other: &Self) {
        self.total = self.total.saturating_add(other.total);
        self.resolved = self.resolved.saturating_add(other.resolved);
        self.blocked = self.blocked.saturating_add(other.blocked);
        self.rewritten = self.rewritten.saturating_add(other.rewritten);
        self.denied = self.denied.saturating_add(other.denied);
        self.refused = self.refused.saturating_add(other.refused);
        self.throttled = self.throttled.saturating_add(other.throttled);
        self.servfail = self.servfail.saturating_add(other.servfail);
        for (total, value) in self.by_transport.iter_mut().zip(other.by_transport) {
            *total = total.saturating_add(value);
        }
    }
}

/// Workers use different shards, so no lock or counter is shared by every core.
const SHARDS: usize = 16;
/// Past this, a shard drops query log records until the collector empties it.
const SHARD_LOG_CAP: usize = 512 * 1024;
/// Past this, a shard drops what only the top lists would count.
const SHARD_STAT_CAP: usize = 256 * 1024;
// Every shard and the collector's spare full, each grown to twice its cap.
const _: () = assert!((SHARDS + 1) * (SHARD_LOG_CAP + SHARD_STAT_CAP) * 2 <= 32 << 20);

/// One worker group's counters and the records waiting for the collector. Aligned so that two
/// shards never share a cache line.
#[repr(align(128))]
#[derive(Default)]
pub(super) struct Shard {
    state: Mutex<ShardState>,
    /// For calls that carry no record.
    latency_sum_us: AtomicU64,
    latency_count: AtomicU64,
    cache_hits: AtomicU64,
    cache_lookups: AtomicU64,
}

#[derive(Default)]
struct ShardState {
    /// Kept when the collector empties the buffers.
    counters: StatCounters,
    /// Records a full buffer turned away: query log, then stats only.
    dropped: [u64; 2],
    /// Query log records, back to back.
    log: Vec<u8>,
    log_count: u32,
    /// Records only the top lists read, without time or tagged fields.
    stat: Vec<u8>,
}

impl ShardState {
    /// Counts the query and adds its record. Ok says whether the shard was empty before; Err,
    /// when the record did not fit, gives how many of its kind this shard has dropped.
    fn push(
        &mut self,
        record: &[u8],
        transport: Transport,
        action: Action,
        log: bool,
        stat: bool,
    ) -> Result<bool, u64> {
        if stat {
            self.counters.record(transport, action);
        }
        let was_empty = self.log.is_empty() && self.stat.is_empty();
        let (buffer, cap, dropped) = if log {
            (&mut self.log, SHARD_LOG_CAP, &mut self.dropped[0])
        } else {
            (&mut self.stat, SHARD_STAT_CAP, &mut self.dropped[1])
        };
        if buffer.len() + record.len() > cap {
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
    /// [`ShardState::push`] under the shard lock.
    pub(super) fn push(
        &self,
        record: &[u8],
        transport: Transport,
        action: Action,
        log: bool,
        stat: bool,
    ) -> Result<bool, u64> {
        self.state
            .lock_recover()
            .push(record, transport, action, log, stat)
    }

    pub(super) fn add_latency(&self, micros: u64) {
        self.latency_sum_us.fetch_add(micros, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn count_cache(&self, hit: bool) {
        self.cache_lookups.fetch_add(1, Ordering::Relaxed);
        if hit {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Swaps the record buffers with `spare`, so neither side allocates again, and returns how many
    /// query log records they held. None when the shard held no records.
    pub(super) fn take(&self, spare: &mut (Vec<u8>, Vec<u8>)) -> Option<usize> {
        let mut state = self.state.lock_recover();
        if state.log.is_empty() && state.stat.is_empty() {
            return None;
        }
        std::mem::swap(&mut state.log, &mut spare.0);
        std::mem::swap(&mut state.stat, &mut spare.1);
        Some(std::mem::take(&mut state.log_count) as usize)
    }

    #[cfg(test)]
    pub(super) fn holds_records(&self) -> bool {
        let state = self.state.lock_recover();
        !state.log.is_empty() || !state.stat.is_empty()
    }
}

pub(super) struct Shards(Box<[Shard]>);

impl Default for Shards {
    fn default() -> Self {
        Self((0..SHARDS).map(|_| Shard::default()).collect())
    }
}

impl Shards {
    /// The calling thread's shard.
    pub(super) fn current(&self) -> &Shard {
        &self.0[shard_index()]
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Shard> {
        self.0.iter()
    }

    /// The counters of every shard, and the records they dropped: query log, then stats only.
    pub(super) fn totals(&self) -> (StatCounters, [u64; 2]) {
        let mut total = StatCounters::default();
        let mut dropped = [0u64; 2];
        for shard in self.0.iter() {
            let state = shard.state.lock_recover();
            total.add(&state.counters);
            for (sum, value) in dropped.iter_mut().zip(state.dropped) {
                *sum = sum.saturating_add(value);
            }
        }
        (total, dropped)
    }

    /// Latency sum and count, cache hits and lookups, over every shard.
    pub(super) fn latency_and_cache(&self) -> [u64; 4] {
        let mut out = [0u64; 4];
        for shard in self.0.iter() {
            for (total, counter) in out.iter_mut().zip([
                &shard.latency_sum_us,
                &shard.latency_count,
                &shard.cache_hits,
                &shard.cache_lookups,
            ]) {
                *total = total.saturating_add(counter.load(Ordering::Relaxed));
            }
        }
        out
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

    use onetdns_proto::{Name, RecordType};

    use crate::querylog::record::{self, Entry, EventDiag};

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
    /// A full shard drops the record; the totals still count it.
    fn a_full_shard_drops_records_but_not_totals() {
        let record = vec![0u8; 1000];
        let mut state = ShardState::default();
        assert_eq!(
            state.push(&record, Transport::Do53Udp, Action::Resolved, true, true),
            Ok(true),
            "빈 샤드에 들어간 첫 레코드는 수집기를 깨워야 한다"
        );
        assert_eq!(
            state.push(&record, Transport::Do53Udp, Action::Resolved, false, true),
            Ok(false)
        );
        let mut accepted = 2;
        while state
            .push(&record, Transport::Do53Udp, Action::Resolved, true, true)
            .is_ok()
        {
            accepted += 1;
        }
        assert_eq!(accepted - 1, SHARD_LOG_CAP / record.len());
        assert_eq!(state.log_count as usize, accepted - 1);
        assert!(state.log.len() <= SHARD_LOG_CAP);
        assert_eq!(
            state.counters.total,
            accepted as u64 + 1,
            "버린 레코드도 세야 한다"
        );
        assert_eq!(
            state.push(&record, Transport::Do53Udp, Action::Resolved, true, false),
            Err(2),
            "샤드가 버린 수를 세지 않는다"
        );
        assert_eq!(
            state.counters.total,
            accepted as u64 + 1,
            "통계 대상이 아니면 세지 않는다"
        );
        assert_eq!(state.dropped, [2, 0]);
    }
}
