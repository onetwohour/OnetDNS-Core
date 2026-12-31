use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Share};

use super::error::QuicError;
use super::memory::btree_retained_bytes;
use crate::varint;

#[derive(Default)]
pub(super) struct Reasm {
    pub(super) recv_offset: u64,
    pending: BTreeMap<u64, VecDeque<u8>>,
    held: usize,
}

impl Reasm {
    pub(super) fn retained_payload_bytes(&self) -> usize {
        btree_retained_bytes::<u64, VecDeque<u8>>(self.pending.len()) + self.held
    }

    pub(super) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub(super) fn push(&mut self, offset: u64, mut data: Vec<u8>) -> Result<Vec<u8>, QuicError> {
        let end = offset
            .checked_add(u64::try_from(data.len()).map_err(|_| QuicError::FlowControl)?)
            .ok_or(QuicError::FlowControl)?;
        if end > varint::MAX {
            return Err(QuicError::FlowControl);
        }
        if end <= self.recv_offset || data.is_empty() {
            return Ok(Vec::new());
        }
        let start = offset.max(self.recv_offset);
        data.drain(..before(offset, data.len(), start));

        let first = self
            .pending
            .range(..start)
            .next_back()
            .filter(|(piece_offset, piece)| end_of(**piece_offset, piece.len()) >= start)
            .map_or(start, |(piece_offset, _)| *piece_offset);
        let mut touched = self.pending.range(first..=end);
        if !touched
            .clone()
            .all(|(piece_offset, piece)| agrees(start, &data, *piece_offset, piece))
        {
            return Err(QuicError::Frame);
        }
        let (piece_offset, piece) = match touched.next_back() {
            Some((&last, _)) => self.join(start, &data, first, last),
            None => (start, VecDeque::from(data)),
        };
        if piece_offset > self.recv_offset {
            self.held += piece.capacity();
            self.pending.insert(piece_offset, piece);
            return Ok(Vec::new());
        }
        if self.pending.is_empty() {
            // An emptied tree keeps its root node.
            self.pending = BTreeMap::new();
        }
        self.recv_offset = end_of(piece_offset, piece.len());
        Ok(Vec::from(piece))
    }

    /// The longest piece stays put, so a byte moves only when its piece at least doubles.
    fn join(&mut self, start: u64, data: &[u8], first: u64, last: u64) -> (u64, VecDeque<u8>) {
        let base_offset = self
            .pending
            .range(first..=last)
            .max_by_key(|(_, piece)| piece.len())
            .map_or(first, |(piece_offset, _)| *piece_offset);
        let mut joined = self.remove(base_offset);
        let head = if first == base_offset {
            VecDeque::new()
        } else {
            self.remove(first)
        };
        let tail = if last == base_offset {
            VecDeque::new()
        } else {
            self.remove(last)
        };
        while let Some((&middle, _)) = self.pending.range(first..=last).next() {
            self.remove(middle);
        }
        let base_end = end_of(base_offset, joined.len());
        #[cfg(test)]
        let base_len = joined.len();

        let (head_front, head_back) = stored(&head, 0..before(first, head.len(), start));
        let data_before = &data[..before(start, data.len(), base_offset)];
        joined.extend(head_front);
        joined.extend(head_back);
        joined.extend(data_before);
        joined.rotate_right(head_front.len() + head_back.len() + data_before.len());

        let data_end = end_of(start, data.len());
        let (tail_front, tail_back) = stored(&tail, before(last, tail.len(), data_end)..tail.len());
        joined.extend(&data[before(start, data.len(), base_end)..]);
        joined.extend(tail_front);
        joined.extend(tail_back);

        #[cfg(test)]
        tests::MOVED.with(|moved| moved.set(moved.get() + joined.len() - base_len));
        (first.min(start), joined)
    }

    fn remove(&mut self, piece_offset: u64) -> VecDeque<u8> {
        let piece = self.pending.remove(&piece_offset).unwrap_or_default();
        self.held -= piece.capacity();
        piece
    }
}

#[derive(Default)]
pub(super) struct CryptoIn {
    asm: Reasm,
    ready: Vec<u8>,
    share: Option<Share>,
}

impl CryptoIn {
    pub(super) fn received(&self) -> u64 {
        self.asm.recv_offset
    }

    pub(super) fn has_pending(&self) -> bool {
        self.asm.has_pending()
    }

    pub(super) fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    pub(super) fn retained_payload_bytes(&self) -> usize {
        self.asm.retained_payload_bytes() + self.ready.capacity()
    }

    pub(super) fn push(&mut self, offset: u64, data: Vec<u8>) -> Result<(), QuicError> {
        let contiguous = self.asm.push(offset, data).map_err(|error| match error {
            QuicError::FlowControl => QuicError::CryptoBufferExceeded,
            other => other,
        })?;
        if self.ready.is_empty() {
            self.ready = contiguous;
        } else {
            self.ready.extend_from_slice(&contiguous);
        }
        Ok(())
    }

    pub(super) fn take_ready(&mut self) -> Vec<u8> {
        let ready = std::mem::take(&mut self.ready);
        let held = self.retained_payload_bytes();
        match &self.share {
            Some(_) if held == 0 => self.share = None,
            Some(share) if held < share.held() => {
                share.resize(share.held(), held);
            }
            _ => {}
        }
        ready
    }

    pub(super) fn pay(&mut self, budget: &Arc<Budget>) -> bool {
        let held = self.retained_payload_bytes();
        if held == 0 {
            return true;
        }
        let share = self.share.get_or_insert_with(|| Share::new(budget.clone()));
        share.resize(share.held(), held)
    }
}

/// RFC 9000: bytes sent twice must be the same.
fn agrees(start: u64, data: &[u8], piece_offset: u64, piece: &VecDeque<u8>) -> bool {
    let incoming = &data[before(start, data.len(), piece_offset)..];
    let from = before(piece_offset, piece.len(), start);
    let shared = incoming.len().min(piece.len() - from);
    let (front, back) = stored(piece, from..from + shared);
    let (incoming_front, incoming_back) = incoming[..shared].split_at(front.len());
    front == incoming_front && back == incoming_back
}

fn stored(piece: &VecDeque<u8>, range: Range<usize>) -> (&[u8], &[u8]) {
    let (front, back) = piece.as_slices();
    let split = front.len();
    (
        &front[range.start.min(split)..range.end.min(split)],
        &back[range.start.saturating_sub(split)..range.end.saturating_sub(split)],
    )
}

fn before(from: u64, len: usize, at: u64) -> usize {
    usize::try_from(at.saturating_sub(from)).map_or(len, |count| count.min(len))
}

fn end_of(offset: u64, len: usize) -> u64 {
    offset + len as u64
}

#[cfg(test)]
#[path = "../../tests/unit/conn/reassembly.rs"]
mod tests;
