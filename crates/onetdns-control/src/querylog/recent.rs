use std::collections::VecDeque;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Share};

use super::record::{self, RecordView};
use super::writer;
use crate::anonymize::AnonymizePrefixes;
use crate::metrics::Metrics;

const CHUNK_TARGET: usize = 64 * 1024;

#[derive(Default)]
pub(crate) struct RecentLog {
    chunks: VecDeque<Chunk>,
    next_id: u64,
    /// Records below this were trimmed, so a reader still before it missed some.
    evicted_below: u64,
    dropped_below: u64,
    skip: usize,
    skip_at: usize,
    len: usize,
    free: Vec<u8>,
    held: Option<Box<Held>>,
}

struct Chunk {
    /// IDs in a chunk are contiguous from here.
    first_id: u64,
    count: usize,
    bytes: Vec<u8>,
}

struct Held {
    from: u64,
    log: RecentLog,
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
    /// IDs start at 1; 0 stands for none.
    pub(crate) fn next_id(&self) -> u64 {
        self.next_id.max(1)
    }

    pub(crate) fn advance_to(&mut self, next: u64) {
        self.next_id = self.next_id.max(next);
    }

    pub(crate) fn skip_dropped(&mut self, next: u64) {
        if next > self.next_id() {
            self.dropped_below = next;
            self.next_id = next;
        }
    }

    pub(crate) fn evicted_below(&self) -> u64 {
        self.evicted_below
    }

    pub(crate) fn lost_for(&self, next_id: u64, live_from: u64) -> bool {
        next_id < self.evicted_below || next_id.max(live_from) < self.dropped_below
    }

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

    pub(crate) fn trim(&mut self, cap: usize, cutoff_us: u64) {
        let mut held: usize = self.chunks.iter().map(|chunk| chunk.bytes.len()).sum();
        while self.chunks.len() > 1 && held > cap.saturating_mul(record::MAX_WITHOUT_TEXT) {
            held -= self.chunks[0].bytes.len();
            self.pop_chunk();
        }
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

    /// Records are in the order collected, not by time, so older ones may stay further on.
    pub(crate) fn expire(&mut self, cutoff_us: u64) {
        while self.first_ts().is_some_and(|ts| ts < cutoff_us) {
            self.pop_record();
        }
    }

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

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u64, RecordView<'_>)> {
        self.iter_from(0)
    }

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
        (start..self.chunks.len())
            .flat_map(move |at| self.chunk(at).skip(if at == start { index } else { 0 }))
    }

    pub(crate) fn newest_first(&self) -> impl Iterator<Item = (u64, RecordView<'_>)> {
        (0..self.chunks.len()).rev().flat_map(|at| {
            let records: Vec<_> = self.chunk(at).collect();
            records.into_iter().rev()
        })
    }

    fn chunk(&self, at: usize) -> impl Iterator<Item = (u64, RecordView<'_>)> {
        let chunk = &self.chunks[at];
        let (skip, mut offset) = if at == 0 {
            (self.skip, self.skip_at)
        } else {
            (0, 0)
        };
        let mut id = chunk.first_id.saturating_add(skip as u64);
        std::iter::from_fn(move || {
            let record = RecordView::parse(chunk.bytes.get(offset..)?)?;
            offset += record.bytes().len();
            id = id.saturating_add(1);
            Some((id - 1, record))
        })
    }

    pub(crate) fn index_after(&self, id: u64) -> usize {
        let mut index = 0;
        for (at, chunk) in self.chunks.iter().enumerate() {
            let skip = if at == 0 { self.skip } else { 0 };
            let first = chunk.first_id.saturating_add(skip as u64);
            let kept = chunk.count - skip;
            if first.saturating_add(kept as u64 - 1) > id {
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

    pub(crate) fn held_from(&self) -> Option<u64> {
        self.held.as_ref().map(|held| held.from)
    }

    pub(crate) fn newest_below(&self, id: u64) -> Option<(u64, RecordView<'_>)> {
        let after = self.index_after(id.saturating_sub(1));
        self.iter_from(after.checked_sub(1)?).next()
    }

    pub(crate) fn renumber_from(&mut self, first: u64) {
        let held = self.held.as_ref().and_then(|held| held.log.first_id());
        if let Some(lowest) = self.first_id().into_iter().chain(held).min() {
            self.shift_ids(first.saturating_sub(lowest));
        }
    }

    pub(crate) fn release(&mut self, base: u64, mut each: impl FnMut(u64, RecordView<'_>)) {
        let held = self.held.take();
        // IDs below `from` are only in the ring, the hold has the next, the ring the newest.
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

pub(crate) fn mask_records(bytes: &mut [u8], prefixes: AnonymizePrefixes) {
    let mut at = 0;
    while let Some(len) = RecordView::parse(&bytes[at..]).map(|record| record.bytes().len()) {
        record::mask_client(&mut bytes[at..at + len], prefixes);
        at += len;
    }
}

#[cfg(test)]
#[path = "../../tests/unit/querylog/recent.rs"]
mod tests;
