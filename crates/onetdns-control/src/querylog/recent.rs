//! In-memory ring of the newest query log records, kept encoded.

use std::collections::VecDeque;

use super::record::{self, RecordView};
use crate::metrics::AnonymizePrefixes;

/// Records go into the newest chunk until it holds this many bytes.
const CHUNK_TARGET: usize = 64 * 1024;

#[derive(Default)]
pub(crate) struct RecentLog {
    chunks: VecDeque<Chunk>,
    /// ID for the next record.
    next_id: u64,
    /// Records numbered below this were trimmed, or dropped before reaching the ring, so a reader
    /// still before it missed some.
    evicted_below: u64,
    /// Records trimmed from the front of the first chunk, and the byte offset after them.
    skip: usize,
    skip_at: usize,
    len: usize,
    /// Buffer of a dropped chunk, reused for the next one.
    free: Vec<u8>,
}

struct Chunk {
    /// IDs in a chunk are contiguous from here.
    first_id: u64,
    count: usize,
    bytes: Vec<u8>,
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
            self.evicted_below = next;
            self.next_id = next;
        }
    }

    pub(crate) fn evicted_below(&self) -> u64 {
        self.evicted_below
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

    /// Appends `other`, whose IDs must all be higher.
    pub(crate) fn append(&mut self, mut other: RecentLog) {
        if other.len == 0 {
            return;
        }
        self.advance_to(other.next_id);
        self.evicted_below = self.evicted_below.max(other.evicted_below);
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
        if self.evicted_below > 0 {
            self.evicted_below = self.evicted_below.saturating_add(offset);
        }
    }

    /// Keeps at most `cap` records, none older than `cutoff_us` when it is not 0.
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
        if cutoff_us == 0 {
            return;
        }
        while self
            .iter()
            .next()
            .is_some_and(|(_, record)| record.ts_us() < cutoff_us)
        {
            self.pop_record();
        }
    }

    fn pop_chunk(&mut self) {
        if let Some(chunk) = self.chunks.pop_front() {
            self.len -= chunk.count - self.skip;
            self.evicted_below = self
                .evicted_below
                .max(chunk.first_id.saturating_add(chunk.count as u64));
            self.skip = 0;
            self.skip_at = 0;
            if chunk.bytes.capacity() > self.free.capacity() {
                self.free = chunk.bytes;
            }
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
                self.skip_at += record.bytes().len();
                self.skip += 1;
                self.len -= 1;
                self.evicted_below = self
                    .evicted_below
                    .max(front.first_id.saturating_add(self.skip as u64));
            }
            // Unreachable for pushed records; drop the chunk rather than loop.
            None => self.pop_chunk(),
        }
    }

    pub(crate) fn clear(&mut self) {
        while !self.chunks.is_empty() {
            self.pop_chunk();
        }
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
    use crate::metrics::Action;
    use crate::querylog::record::{encode, Entry, EventDiag};
    use onetdns_core::Transport;
    use onetdns_proto::Name;

    /// `count` records from `first_id`; name and timestamp come from the ID.
    fn batch(first_id: u64, count: u64) -> Vec<u8> {
        let mut out = Vec::new();
        for id in first_id..first_id + count {
            let name = Name::from_str(&format!("q{id}.example")).unwrap();
            encode(
                &mut out,
                &Entry {
                    ts_us: id,
                    latency_us: 0,
                    transport: Transport::Do53Udp,
                    action: Action::Resolved,
                    client: "192.0.2.1".parse().unwrap(),
                    qname: Some(name.as_uncompressed_wire()),
                    qtype: None,
                    stat: false,
                    diag: &EventDiag::default(),
                },
            );
        }
        out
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
        assert_eq!(
            theirs.evicted_below(),
            6,
            "우리 쪽에서 잘린 레코드를 잊었다"
        );
    }

    #[test]
    /// A reader has missed records only when they were trimmed or dropped, not when IDs were skipped.
    fn evictions_tell_readers_what_they_missed() {
        let mut log = RecentLog::default();
        log.push(1, &batch(1, 4), 4);
        log.trim(3, 0);
        assert_eq!(log.evicted_below(), 2);
        assert!(log.holds_from(2));
        assert!(!log.holds_from(1));
        log.advance_to(10);
        assert_eq!(log.evicted_below(), 2, "건너뛴 ID를 잃은 레코드로 셌다");
        assert!(!log.holds_from(4), "기록이 없는 ID를 링이 가졌다고 했다");
        log.push(10, &batch(10, 2), 2);
        log.skip_dropped(15);
        assert_eq!((log.evicted_below(), log.next_id()), (15, 15));
        log.clear();
        assert_eq!(log.evicted_below(), 15);
        assert!(log.holds_from(15));
    }

    #[test]
    fn masking_reaches_every_kept_record() {
        let mut log = RecentLog::default();
        log.push(1, &batch(1, 3), 3);
        log.mask(AnonymizePrefixes { v4: 24, v6: 48 });
        assert!(log
            .iter()
            .all(|(_, record)| record.client().to_string() == "192.0.2.0"));
    }
}
