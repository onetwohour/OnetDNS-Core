//! In-memory ring of the newest query log records, kept encoded.

use std::collections::VecDeque;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Share};

use super::record::{self, RecordView};
use super::writer;
use crate::metrics::{AnonymizePrefixes, Metrics};

/// Records go into the newest chunk until it holds this many bytes.
const CHUNK_TARGET: usize = 64 * 1024;

#[derive(Default)]
pub(crate) struct RecentLog {
    chunks: VecDeque<Chunk>,
    /// ID for the next record.
    next_id: u64,
    /// Records numbered below this were trimmed from the front, so a reader still before it missed
    /// some.
    evicted_below: u64,
    /// The end of the last records dropped before reaching the ring, or trimmed from a log
    /// appended after records this one still holds.
    dropped_below: u64,
    /// Records trimmed from the front of the first chunk, and the byte offset after them.
    skip: usize,
    skip_at: usize,
    len: usize,
    /// Buffer of a dropped chunk, reused for the next one.
    free: Vec<u8>,
    /// What trimming dropped that a store about to open still needs. Readers do not see it.
    held: Option<Box<Held>>,
}

struct Chunk {
    /// IDs in a chunk are contiguous from here.
    first_id: u64,
    count: usize,
    bytes: Vec<u8>,
}

/// Records trimmed from the ring while the store was closed, for when it opens.
struct Held {
    /// Records numbered from here are held; the store has the ones below.
    from: u64,
    log: RecentLog,
    /// Pays for the bytes of the records in `log`.
    share: Share,
    metrics: Arc<Metrics>,
}

impl Held {
    fn new(from: u64, metrics: Arc<Metrics>, share: Share) -> Box<Self> {
        Box::new(Held {
            from,
            log: RecentLog::default(),
            share,
            metrics,
        })
    }

    fn keep(&mut self, id: u64, record: &[u8]) {
        if id >= self.from && self.pay(record.len(), 1) {
            self.log.push(id, record, 1);
        }
    }

    /// Keeps what the store needs of `chunk`, whose first `skip` records, up to byte `skip_at`,
    /// are gone.
    fn keep_chunk(&mut self, chunk: Chunk, skip: usize, skip_at: usize) {
        if skip == 0 && chunk.first_id >= self.from {
            if self.pay(chunk.bytes.len(), chunk.count) {
                self.log.len += chunk.count;
                self.log
                    .advance_to(chunk.first_id.saturating_add(chunk.count as u64));
                self.log.chunks.push_back(chunk);
            }
            return;
        }
        let (mut at, mut id) = (skip_at, chunk.first_id.saturating_add(skip as u64));
        while let Some(len) =
            RecordView::parse(&chunk.bytes[at..]).map(|record| record.bytes().len())
        {
            self.keep(id, &chunk.bytes[at..at + len]);
            at += len;
            id = id.saturating_add(1);
        }
    }

    /// Pays for `bytes` more, of `count` records, letting the oldest go while the share refuses.
    /// False, counting the records dropped, when it refuses with nothing held.
    fn pay(&mut self, bytes: usize, count: usize) -> bool {
        loop {
            let held = self.share.held();
            if self.share.resize(held, held + bytes) {
                return true;
            }
            let Some(oldest) = self.log.chunks.pop_front() else {
                writer::count_dropped(&self.metrics, count as u64);
                return false;
            };
            self.share.resize(held, held - oldest.bytes.len());
            self.log.len -= oldest.count;
            writer::count_dropped(&self.metrics, oldest.count as u64);
        }
    }

    fn clear(&mut self) {
        self.log = RecentLog::default();
        let held = self.share.held();
        self.share.resize(held, 0);
    }
}

impl RecentLog {
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// IDs start at 1; 0 stands for none.
    pub(crate) fn next_id(&self) -> u64 {
        self.next_id.max(1)
    }

    /// Skips IDs below `next`.
    pub(crate) fn advance_to(&mut self, next: u64) {
        self.next_id = self.next_id.max(next);
    }

    /// Skips IDs below `next` whose records were dropped before reaching the ring.
    pub(crate) fn skip_dropped(&mut self, next: u64) {
        if next > self.next_id() {
            self.dropped_below = next;
            self.next_id = next;
        }
    }

    pub(crate) fn evicted_below(&self) -> u64 {
        self.evicted_below
    }

    /// Whether a reader at `next_id`, which subscribed when the next ID was `live_from`, missed
    /// records: they were trimmed, or dropped after it subscribed.
    pub(crate) fn lost_for(&self, next_id: u64, live_from: u64) -> bool {
        next_id < self.evicted_below || next_id.max(live_from) < self.dropped_below
    }

    /// Whether the ring holds a record for every ID from `from` up to the next.
    pub(crate) fn holds_from(&self, from: u64) -> bool {
        let mut expect = from;
        for (at, chunk) in self.chunks.iter().enumerate() {
            let skip = if at == 0 { self.skip } else { 0 };
            let end = chunk.first_id.saturating_add(chunk.count as u64);
            if end <= expect {
                continue;
            }
            if chunk.first_id.saturating_add(skip as u64) > expect {
                return false;
            }
            expect = end;
        }
        expect >= self.next_id()
    }

    /// Appends `count` valid records numbered from `first_id`, which must be at least `next_id`.
    pub(crate) fn push(&mut self, first_id: u64, bytes: &[u8], count: usize) {
        if count == 0 {
            return;
        }
        self.advance_to(first_id.saturating_add(count as u64));
        match self.chunks.back_mut() {
            Some(last)
                if last.first_id.saturating_add(last.count as u64) == first_id
                    && last.bytes.len() + bytes.len() <= CHUNK_TARGET =>
            {
                last.bytes.extend_from_slice(bytes);
                last.count += count;
            }
            _ => {
                let mut chunk_bytes = std::mem::take(&mut self.free);
                chunk_bytes.clear();
                chunk_bytes.extend_from_slice(bytes);
                self.chunks.push_back(Chunk {
                    first_id,
                    count,
                    bytes: chunk_bytes,
                });
            }
        }
        self.len += count;
    }

    /// Appends `other`, whose IDs must all be higher, and takes over its hold.
    pub(crate) fn append(&mut self, mut other: RecentLog) {
        if let Some(held) = other.held.take() {
            self.held = Some(held);
        }
        if other.len == 0 {
            return;
        }
        self.advance_to(other.next_id);
        if self.len == 0 {
            self.evicted_below = self.evicted_below.max(other.evicted_below);
            self.dropped_below = self.dropped_below.max(other.dropped_below);
        } else {
            // What `other` lost lies between the records here and its own.
            self.dropped_below = self
                .dropped_below
                .max(other.evicted_below)
                .max(other.dropped_below);
        }
        if let Some(first) = other.chunks.front_mut() {
            first.bytes.drain(..other.skip_at);
            first.first_id = first.first_id.saturating_add(other.skip as u64);
            first.count -= other.skip;
        }
        self.len += other.len;
        self.chunks.extend(other.chunks);
    }

    /// Adds `offset` to every ID.
    pub(crate) fn shift_ids(&mut self, offset: u64) {
        for chunk in &mut self.chunks {
            chunk.first_id = chunk.first_id.saturating_add(offset);
        }
        self.next_id = self.next_id().saturating_add(offset);
        for below in [&mut self.evicted_below, &mut self.dropped_below] {
            if *below > 0 {
                *below = below.saturating_add(offset);
            }
        }
        if let Some(held) = self.held.as_deref_mut() {
            held.from = held.from.saturating_add(offset);
            held.log.shift_ids(offset);
        }
    }

    /// Keeps at most `cap` records, then expires those older than `cutoff_us`.
    pub(crate) fn trim(&mut self, cap: usize, cutoff_us: u64) {
        while self.len > cap {
            let excess = self.len - cap;
            let front = &self.chunks[0];
            if front.count - self.skip <= excess {
                self.pop_chunk();
            } else {
                self.pop_record();
            }
        }
        self.expire(cutoff_us);
    }

    /// Drops the records older than `cutoff_us` from the front. Records are numbered in the order
    /// they were collected, not their time, so older ones further on stay; readers skip them.
    pub(crate) fn expire(&mut self, cutoff_us: u64) {
        while self.first_ts().is_some_and(|ts| ts < cutoff_us) {
            self.pop_record();
        }
    }

    /// The time of the first record.
    pub(crate) fn first_ts(&self) -> Option<u64> {
        self.iter().next().map(|(_, record)| record.ts_us())
    }

    fn pop_chunk(&mut self) {
        let Some(chunk) = self.chunks.pop_front() else {
            return;
        };
        let (skip, skip_at) = (
            std::mem::take(&mut self.skip),
            std::mem::take(&mut self.skip_at),
        );
        self.len -= chunk.count - skip;
        self.evicted_below = self
            .evicted_below
            .max(chunk.first_id.saturating_add(chunk.count as u64));
        if let Some(held) = self.held.as_deref_mut() {
            held.keep_chunk(chunk, skip, skip_at);
        } else if chunk.bytes.capacity() > self.free.capacity() {
            self.free = chunk.bytes;
        }
    }

    fn pop_record(&mut self) {
        let Some(front) = self.chunks.front() else {
            return;
        };
        if self.skip + 1 >= front.count {
            self.pop_chunk();
            return;
        }
        match RecordView::parse(&front.bytes[self.skip_at..]) {
            Some(record) => {
                let id = front.first_id.saturating_add(self.skip as u64);
                if let Some(held) = self.held.as_deref_mut() {
                    held.keep(id, record.bytes());
                }
                self.skip_at += record.bytes().len();
                self.skip += 1;
                self.len -= 1;
                self.evicted_below = self.evicted_below.max(id.saturating_add(1));
            }
            // Unreachable for pushed records; drop the chunk rather than loop.
            None => self.pop_chunk(),
        }
    }

    /// Empties the ring and the hold, which goes on.
    pub(crate) fn clear(&mut self) {
        let held = self.held.take();
        while !self.chunks.is_empty() {
            self.pop_chunk();
        }
        self.held = held.map(|mut held| {
            held.clear();
            held
        });
    }

    /// Oldest first, with their IDs.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (u64, RecordView<'_>)> {
        self.iter_from(0)
    }

    /// Like `iter`, starting at the `index`th record; whole chunks before it are skipped.
    pub(crate) fn iter_from(
        &self,
        mut index: usize,
    ) -> impl Iterator<Item = (u64, RecordView<'_>)> {
        let mut start = self.chunks.len();
        for (at, chunk) in self.chunks.iter().enumerate() {
            let kept = chunk.count - if at == 0 { self.skip } else { 0 };
            if index < kept {
                start = at;
                break;
            }
            index -= kept;
        }
        let (skip, skip_at) = (self.skip, self.skip_at);
        self.chunks
            .iter()
            .enumerate()
            .skip(start)
            .flat_map(move |(at, chunk)| {
                let (mut offset, mut id) = if at == 0 {
                    (skip_at, chunk.first_id.saturating_add(skip as u64))
                } else {
                    (0, chunk.first_id)
                };
                let mut pass = if at == start { index } else { 0 };
                std::iter::from_fn(move || loop {
                    let record = RecordView::parse(chunk.bytes.get(offset..)?)?;
                    offset += record.bytes().len();
                    id = id.saturating_add(1);
                    if pass == 0 {
                        return Some((id - 1, record));
                    }
                    pass -= 1;
                })
            })
    }

    /// Index of the first record with an ID above `id`.
    pub(crate) fn index_after(&self, id: u64) -> usize {
        let mut index = 0;
        for (at, chunk) in self.chunks.iter().enumerate() {
            let skip = if at == 0 { self.skip } else { 0 };
            let first = chunk.first_id.saturating_add(skip as u64);
            let kept = chunk.count - skip;
            if first.saturating_add(kept as u64 - 1) > id {
                // IDs within a chunk are contiguous.
                return index + id.saturating_add(1).saturating_sub(first) as usize;
            }
            index += kept;
        }
        index
    }

    pub(crate) fn first_id(&self) -> Option<u64> {
        let front = self.chunks.front()?;
        Some(front.first_id.saturating_add(self.skip as u64))
    }

    pub(crate) fn mask(&mut self, prefixes: AnonymizePrefixes) {
        for chunk in &mut self.chunks {
            mask_records(&mut chunk.bytes, prefixes);
        }
        if let Some(held) = self.held.as_deref_mut() {
            held.log.mask(prefixes);
        }
    }

    /// Holds the records numbered from `from` that trimming drops, until `release`, in a share of
    /// `budget`. A hold already in place stays as it is.
    pub(crate) fn hold_from(&mut self, from: u64, metrics: &Arc<Metrics>, budget: &Arc<Budget>) {
        if self.held.is_none() {
            let share = Share::new(budget.clone());
            self.held = Some(Held::new(from, metrics.clone(), share));
        }
    }

    pub(crate) fn holding(&self) -> bool {
        self.held.is_some()
    }

    pub(crate) fn drop_hold(&mut self) {
        self.held = None;
    }

    /// Where the hold starts, while there is one.
    pub(crate) fn held_from(&self) -> Option<u64> {
        self.held.as_ref().map(|held| held.from)
    }

    /// The newest record in the ring numbered below `id`.
    pub(crate) fn newest_below(&self, id: u64) -> Option<(u64, RecordView<'_>)> {
        let after = self.index_after(id.saturating_sub(1));
        self.iter_from(after.checked_sub(1)?).next()
    }

    /// Numbers every record, held or in the ring, from `first` on at least, in the same order.
    pub(crate) fn renumber_from(&mut self, first: u64) {
        let held = self.held.as_ref().and_then(|held| held.log.first_id());
        if let Some(lowest) = self.first_id().into_iter().chain(held).min() {
            self.shift_ids(first.saturating_sub(lowest));
        }
    }

    /// Ends the hold and passes every record numbered from `base` on, held or in the ring, oldest
    /// first.
    pub(crate) fn release(&mut self, base: u64, mut each: impl FnMut(u64, RecordView<'_>)) {
        let held = self.held.take();
        // IDs below `from` are only in the ring, the hold has the next ones, and the ring the newest.
        let from = held.as_ref().map_or(u64::MAX, |held| held.from);
        for (id, record) in self.iter_from_id(base).take_while(|(id, _)| *id < from) {
            each(id, record);
        }
        if let Some(held) = held {
            let newer = self.iter_from_id(base.max(from));
            for (id, record) in held.log.iter_from_id(base).chain(newer) {
                each(id, record);
            }
        }
    }

    fn iter_from_id(&self, id: u64) -> impl Iterator<Item = (u64, RecordView<'_>)> {
        self.iter_from(self.index_after(id.saturating_sub(1)))
    }
}

/// Masks the client of every record back to back in `bytes`.
pub(crate) fn mask_records(bytes: &mut [u8], prefixes: AnonymizePrefixes) {
    let mut at = 0;
    while let Some(len) = RecordView::parse(&bytes[at..]).map(|record| record.bytes().len()) {
        record::mask_client(&mut bytes[at..at + len], prefixes);
        at += len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::querylog::testing::batch;
    use std::sync::atomic::Ordering;

    /// A budget no hold in these tests fills.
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
        // Not contiguous, so a second chunk.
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
        // Shifting renumbers; the records keep their old times.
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
    /// A reader has missed records only when they were trimmed, or dropped after it subscribed; not
    /// when IDs were skipped.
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
        // Gaps start new chunks, so the trim takes part of one, a whole one and a single record.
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
    /// A successor's log is renumbered behind its predecessor's; the store still gets IDs in order.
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
    /// The hold lets its oldest go only as far as the share needs, so it keeps all of the share but
    /// a chunk.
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
}
