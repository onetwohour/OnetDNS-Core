//! Reassembly of CRYPTO and STREAM data that arrives out of order.

use std::collections::VecDeque;
use std::ops::Range;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Share};

use super::error::QuicError;
use super::limits::MAX_PENDING_FRAGMENTS;
use crate::varint;

#[cfg(test)]
thread_local! {
    /// So tests can pin how many bytes joining pieces moves.
    static MOVED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Default)]
/// Reassembles data that arrives out of order: the contiguous prefix comes out, the rest waits.
pub(super) struct Reasm {
    /// Contiguous up to here.
    pub(super) recv_offset: u64,
    /// Data past a gap, as pieces sorted by offset with a gap before each.
    pending: Vec<(u64, VecDeque<u8>)>,
    /// Capacity of the pieces.
    held: usize,
}

impl Reasm {
    /// Includes the spare capacity of the list and of each piece.
    pub(super) fn retained_payload_bytes(&self) -> usize {
        self.pending.capacity() * std::mem::size_of::<(u64, VecDeque<u8>)>() + self.held
    }

    pub(super) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Takes a piece and returns what became contiguous. FlowControl past the largest offset or for
    /// a full list, Frame when the data differs from what was received.
    pub(super) fn push(&mut self, offset: u64, mut data: Vec<u8>) -> Result<Vec<u8>, QuicError> {
        let end = offset
            .checked_add(u64::try_from(data.len()).map_err(|_| QuicError::FlowControl)?)
            .ok_or(QuicError::FlowControl)?;
        if end > varint::MAX {
            return Err(QuicError::FlowControl);
        }
        if end <= self.recv_offset {
            return Ok(Vec::new());
        }
        let start = offset.max(self.recv_offset);
        data.drain(..before(offset, data.len(), start));

        // The pieces the data overlaps or touches; with them it makes one piece.
        let first = self
            .pending
            .partition_point(|(piece_offset, piece)| end_of(*piece_offset, piece.len()) < start);
        let last =
            first + self.pending[first..].partition_point(|(piece_offset, _)| *piece_offset <= end);
        let touched = &self.pending[first..last];
        if !touched
            .iter()
            .all(|(piece_offset, piece)| agrees(start, &data, *piece_offset, piece))
        {
            return Err(QuicError::Frame);
        }
        if touched.is_empty()
            && start > self.recv_offset
            && self.pending.len() >= MAX_PENDING_FRAGMENTS
        {
            return Err(QuicError::FlowControl);
        }

        self.held -= touched
            .iter()
            .map(|(_, piece)| piece.capacity())
            .sum::<usize>();
        let (piece_offset, piece) = if touched.is_empty() {
            (start, VecDeque::from(data))
        } else {
            join(start, &data, &mut self.pending[first..last])
        };
        if piece_offset > self.recv_offset {
            self.held += piece.capacity();
            self.pending.splice(first..last, [(piece_offset, piece)]);
            return Ok(Vec::new());
        }
        self.pending.drain(first..last);
        if self.pending.is_empty() {
            self.pending = Vec::new();
        }
        self.recv_offset = end_of(piece_offset, piece.len());
        Ok(Vec::from(piece))
    }
}

/// The CRYPTO data of one level that TLS has not read, which waits under the handshake budget.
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

    /// Unpaid until [`CryptoIn::pay`]; FlowControl from [`Reasm::push`] is CryptoBufferExceeded.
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

    #[cfg(test)]
    pub(super) fn paid(&self) -> Option<usize> {
        self.share.as_ref().map(Share::held)
    }

    /// Has a share of `budget` pay for what waits. False when the budget refuses.
    pub(super) fn pay(&mut self, budget: &Arc<Budget>) -> bool {
        let held = self.retained_payload_bytes();
        if held == 0 {
            return true;
        }
        let share = self.share.get_or_insert_with(|| Share::new(budget.clone()));
        share.resize(share.held(), held)
    }
}

/// The data at `start` and `pieces`, the pieces it overlaps or touches, as one piece. The data
/// holds every byte of the pieces in its range, so only the first piece adds bytes before it and
/// only the last after it. The longest piece keeps its bytes and the rest move in around it, so a
/// stored byte moves only when the piece it is in at least doubles, however the peer cuts and
/// orders the data.
fn join(start: u64, data: &[u8], pieces: &mut [(u64, VecDeque<u8>)]) -> (u64, VecDeque<u8>) {
    let longest = (0..pieces.len())
        .max_by_key(|&piece| pieces[piece].1.len())
        .unwrap_or_default();
    let joined_start = pieces[0].0.min(start);
    let base_offset = pieces[longest].0;
    let mut joined = std::mem::take(&mut pieces[longest].1);
    let base_end = end_of(base_offset, joined.len());
    #[cfg(test)]
    let base_len = joined.len();

    // The base left an empty piece behind, so as the first or the last piece it adds nothing.
    let (first_offset, first) = &pieces[0];
    let (head_front, head_back) = stored(first, 0..before(*first_offset, first.len(), start));
    let data_before = &data[..before(start, data.len(), base_offset)];
    joined.extend(head_front);
    joined.extend(head_back);
    joined.extend(data_before);
    joined.rotate_right(head_front.len() + head_back.len() + data_before.len());

    let (last_offset, last) = &pieces[pieces.len() - 1];
    let data_end = end_of(start, data.len());
    let tail = before(*last_offset, last.len(), data_end)..last.len();
    let (tail_front, tail_back) = stored(last, tail);
    joined.extend(&data[before(start, data.len(), base_end)..]);
    joined.extend(tail_front);
    joined.extend(tail_back);

    #[cfg(test)]
    MOVED.with(|moved| moved.set(moved.get() + joined.len() - base_len));
    (joined_start, joined)
}

/// Whether the data at `start` and the piece at `piece_offset` hold the same bytes where they
/// overlap; a peer that sends the same bytes twice must send the same contents.
fn agrees(start: u64, data: &[u8], piece_offset: u64, piece: &VecDeque<u8>) -> bool {
    let incoming = &data[before(start, data.len(), piece_offset)..];
    let from = before(piece_offset, piece.len(), start);
    let shared = incoming.len().min(piece.len() - from);
    let (front, back) = stored(piece, from..from + shared);
    let (incoming_front, incoming_back) = incoming[..shared].split_at(front.len());
    front == incoming_front && back == incoming_back
}

/// The bytes of `piece` in `range`, as the two slices a deque keeps them in.
fn stored(piece: &VecDeque<u8>, range: Range<usize>) -> (&[u8], &[u8]) {
    let (front, back) = piece.as_slices();
    let split = front.len();
    (
        &front[range.start.min(split)..range.end.min(split)],
        &back[range.start.saturating_sub(split)..range.end.saturating_sub(split)],
    )
}

/// How many of the `len` bytes stored from `from` come before `at`.
fn before(from: u64, len: usize, at: u64) -> usize {
    usize::try_from(at.saturating_sub(from)).map_or(len, |count| count.min(len))
}

fn end_of(offset: u64, len: usize) -> u64 {
    offset + len as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembly_deduplicates_retransmitted_future_fragment() {
        let mut reasm = Reasm::default();
        for _ in 0..(MAX_PENDING_FRAGMENTS * 4) {
            assert!(reasm.push(100, b"future".to_vec()).unwrap().is_empty());
        }
        assert_eq!(reasm.pending.len(), 1);
        assert_eq!(reasm.pending[0].1.len(), 6);
    }

    #[test]
    fn reassembly_merges_consistent_overlaps_and_delivers_once() {
        let mut reasm = Reasm::default();
        assert!(reasm.push(3, b"def".to_vec()).unwrap().is_empty());
        assert_eq!(reasm.push(0, b"abcdef".to_vec()).unwrap(), b"abcdef");
        assert!(reasm.pending.is_empty());
        assert_eq!(reasm.recv_offset, 6);
    }

    #[test]
    fn reassembly_rejects_conflicting_overlap_without_corrupting_state() {
        let mut reasm = Reasm::default();
        assert!(reasm.push(3, b"def".to_vec()).unwrap().is_empty());
        assert_eq!(reasm.push(4, b"XX".to_vec()), Err(QuicError::Frame));
        assert_eq!(reasm.push(0, b"abc".to_vec()).unwrap(), b"abcdef");
        assert!(reasm.pending.is_empty());
    }

    #[test]
    /// A full list refuses another piece that would wait, not data that comes out at once.
    fn a_full_list_refuses_only_data_that_would_wait() {
        let mut reasm = Reasm::default();
        let pieces = u64::try_from(MAX_PENDING_FRAGMENTS).unwrap();
        for piece in 0..pieces {
            assert!(reasm.push(10 + 2 * piece, vec![0]).unwrap().is_empty());
        }
        assert_eq!(reasm.push(1000, vec![0]), Err(QuicError::FlowControl));
        assert_eq!(reasm.push(0, b"abc".to_vec()).unwrap(), b"abc");
        assert_eq!(reasm.pending.len(), MAX_PENDING_FRAGMENTS);
    }

    #[test]
    fn crypto_data_waits_only_under_its_budget() {
        let budget = Arc::new(Budget::new(4096));
        let mut crypto = CryptoIn::default();
        crypto.push(100, vec![1; 50]).unwrap();
        assert!(crypto.pay(&budget));
        assert_eq!(budget.used(), crypto.retained_payload_bytes());
        crypto.push(200, vec![1; 8192]).unwrap();
        assert!(
            !crypto.pay(&budget),
            "예산을 넘는 데이터를 기다리게 했습니다"
        );
        drop(crypto);
        assert_eq!(budget.used(), 0, "버린 단계의 몫이 남았습니다");

        let mut crypto = CryptoIn::default();
        crypto.push(0, vec![1; 10]).unwrap();
        assert_eq!(crypto.take_ready(), [1; 10]);
        assert!(crypto.pay(&budget));
        assert_eq!(crypto.paid(), None, "바로 읽은 데이터에 몫을 잡았습니다");

        crypto.push(30, vec![3; 5]).unwrap();
        crypto.push(20, vec![2; 5]).unwrap();
        assert!(crypto.pay(&budget));
        crypto.push(10, vec![1; 10]).unwrap();
        assert!(crypto.pay(&budget));
        assert_eq!(budget.used(), crypto.retained_payload_bytes());
        assert_eq!(crypto.take_ready(), [[1; 10].as_slice(), &[2; 5]].concat());
        assert!(crypto.has_pending());
        assert_eq!(
            budget.used(),
            crypto.retained_payload_bytes(),
            "읽은 데이터의 몫이 남았습니다"
        );
        crypto.push(25, vec![2; 5]).unwrap();
        crypto.take_ready();
        assert_eq!(budget.used(), 0, "TLS 가 읽은 데이터의 몫이 남았습니다");
        assert_eq!(crypto.paid(), None);

        assert_eq!(
            crypto.push(varint::MAX, vec![0]),
            Err(QuicError::CryptoBufferExceeded)
        );
    }

    #[test]
    /// Data sent backwards, one byte at a time or two at a time with the second filling the hole
    /// before the piece after it, joins the longest piece it touches, which keeps its bytes.
    fn data_sent_backwards_moves_each_byte_once() {
        let total: u16 = 4096;
        let byte = |offset: u16| offset.to_le_bytes()[0];
        let one_at_a_time: Vec<u16> = (1..total).rev().collect();
        let filling_holes: Vec<u16> = std::iter::once(total - 1)
            .chain(
                (1..total - 1)
                    .step_by(2)
                    .rev()
                    .flat_map(|odd| [odd, odd + 1]),
            )
            .collect();
        for order in [one_at_a_time, filling_holes] {
            let mut reasm = Reasm::default();
            MOVED.with(|moved| moved.set(0));
            for offset in order {
                let newly = reasm.push(u64::from(offset), vec![byte(offset)]);
                assert!(newly.unwrap().is_empty());
            }
            let out = reasm.push(0, vec![byte(0)]).unwrap();
            assert_eq!(out, (0..total).map(byte).collect::<Vec<_>>());
            assert_eq!(
                MOVED.with(std::cell::Cell::get),
                usize::from(total) - 1,
                "바이트마다 한 번만 옮겨야 합니다"
            );
        }
    }

    #[test]
    /// However the data is cut, ordered and repeated, it comes out once and in order.
    fn data_cut_shuffled_and_repeated_comes_out_in_order() {
        let stream: Vec<u8> = (0u16..6000)
            .map(|at| at.to_le_bytes()[0] ^ at.to_le_bytes()[1])
            .collect();
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % u64::try_from(bound).unwrap()).unwrap()
        };
        let mut pieces = Vec::new();
        let mut at = 0;
        while at < stream.len() {
            let len = (1 + random(64)).min(stream.len() - at);
            pieces.push(at..at + len);
            at += len;
        }
        for _ in 0..40 {
            let from = random(stream.len());
            pieces.push(from..(from + 1 + random(200)).min(stream.len()));
        }
        for index in (1..pieces.len()).rev() {
            pieces.swap(index, random(index + 1));
        }

        let mut reasm = Reasm::default();
        let mut out = Vec::new();
        for piece in pieces {
            let offset = u64::try_from(piece.start).unwrap();
            out.extend(reasm.push(offset, stream[piece].to_vec()).unwrap());
            let walked: usize = reasm
                .pending
                .iter()
                .map(|(_, piece)| piece.capacity())
                .sum();
            assert_eq!(reasm.held, walked, "조각 용량 합계가 실제와 같아야 합니다");
        }
        assert_eq!(
            out, stream,
            "조각을 섞어 보내도 데이터는 한 번씩 순서대로 나와야 합니다"
        );
        assert!(!reasm.has_pending());
    }
}
