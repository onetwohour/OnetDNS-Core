//! Stream data accepted but not yet framed. Frames are cut from it as packets are built, so a peer
//! that raises flow control limits a byte at a time gets one-byte frames only as fast as packets go
//! out, not a frame for every byte it allowed.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem::size_of;

use onetdns_core::memory::CountedMap;

use super::memory::btree_retained_bytes;
use crate::frame::Frame;

/// Where a stream waits for its turn.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Turn {
    /// In the turn queue.
    Queued,
    /// Until the peer raises the stream's flow control limit.
    Credit,
    /// Until the peer allows more of this side's streams.
    Streams,
    /// Stopped by the peer. Leaves when its place in the turn queue comes first.
    Gone,
}

/// A stream's data not yet framed.
pub(super) struct PendingStreamSend {
    /// Stream offset of `data[0]`.
    offset: u64,
    data: Vec<u8>,
    /// Bytes already framed.
    cursor: usize,
    fin: bool,
    turn: Turn,
}

impl PendingStreamSend {
    /// Stream offset of the next byte to frame.
    pub(super) fn next_offset(&self) -> u64 {
        self.offset + self.cursor as u64
    }

    pub(super) fn remaining(&self) -> usize {
        self.data.len() - self.cursor
    }
}

/// One entry per stream with data to frame, and the order streams are framed in. A stream waiting
/// for a limit leaves the turn queue until the peer raises that limit, so building a packet never
/// looks at it.
#[derive(Default)]
pub(super) struct PendingSends {
    streams: CountedMap<u64, PendingStreamSend>,
    /// IDs of the Queued and Gone entries, one each, in turn order.
    turns: VecDeque<u64>,
    /// This side's streams over the peer's stream limit: bidirectional, then unidirectional. This
    /// tree and the next are replaced once empty, as an emptied tree keeps its root leaf.
    over_limit: [BTreeSet<u64>; 2],
    /// Streams given up while over the limit, by kind as in `over_limit`, with the code each is
    /// reset with once the limit covers it. The peer opens such a stream when it sees a later one,
    /// so it must still be ended.
    abandoned: [BTreeMap<u64, u64>; 2],
    /// Heap the pending data owns.
    heap: usize,
}

impl PendingSends {
    pub(super) fn retained_bytes(&self) -> usize {
        self.streams.held()
            + self.turns.capacity() * size_of::<u64>()
            + self
                .over_limit
                .iter()
                .map(|ids| btree_retained_bytes::<u64, ()>(ids.len()))
                .sum::<usize>()
            + self
                .abandoned
                .iter()
                .map(|ids| btree_retained_bytes::<u64, u64>(ids.len()))
                .sum::<usize>()
            + self.heap
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.streams.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    pub(super) fn get(&self, id: u64) -> Option<&PendingStreamSend> {
        self.streams.get(&id)
    }

    /// Queues `data`, which starts at stream offset `offset`, after what the stream has pending. A
    /// stream with nothing pending takes the last turn.
    pub(super) fn add(&mut self, id: u64, offset: u64, data: Vec<u8>, fin: bool) {
        match self.streams.entry(id) {
            Entry::Occupied(mut entry) => {
                let pending = entry.get_mut();
                debug_assert_eq!(pending.offset + pending.data.len() as u64, offset);
                debug_assert_ne!(pending.turn, Turn::Gone);
                self.heap -= pending.data.capacity();
                pending.offset += pending.cursor as u64;
                pending.data.drain(..pending.cursor);
                pending.cursor = 0;
                pending.data.extend_from_slice(&data);
                pending.fin = fin;
                self.heap += pending.data.capacity();
            }
            Entry::Vacant(entry) => {
                self.heap += data.capacity();
                entry.insert(PendingStreamSend {
                    offset,
                    data,
                    cursor: 0,
                    fin,
                    turn: Turn::Queued,
                });
                self.turns.push_back(id);
            }
        }
    }

    /// The stream whose turn it is. It keeps the turn until it takes a frame or waits.
    pub(super) fn first_turn(&mut self) -> Option<u64> {
        while let Some(&id) = self.turns.front() {
            if self
                .streams
                .get(&id)
                .is_some_and(|pending| pending.turn == Turn::Queued)
            {
                return Some(id);
            }
            self.turns.pop_front();
            self.streams.remove(&id);
        }
        None
    }

    /// A STREAM frame of the next `len` bytes, at most what remains, of the stream whose turn it
    /// is. The stream keeps the turn while data remains: a DNS message is of use only whole, so
    /// taking turns would only make every answer arrive later, and a stream framed in part holds
    /// its frames besides its data, which this keeps to one stream at a time. A frame taking all
    /// the data takes the buffer itself.
    pub(super) fn take(&mut self, id: u64, len: usize) -> Option<Frame> {
        debug_assert_eq!(self.turns.front(), Some(&id));
        let pending = self.streams.get_mut(&id)?;
        let offset = pending.next_offset();
        let len = len.min(pending.remaining());
        if len < pending.remaining() {
            let data = pending.data[pending.cursor..pending.cursor + len].to_vec();
            pending.cursor += len;
            return Some(Frame::Stream {
                id,
                offset,
                fin: false,
                data,
            });
        }
        self.turns.pop_front();
        let pending = self.streams.remove(&id)?;
        self.heap -= pending.data.capacity();
        let data = if pending.cursor == 0 {
            pending.data
        } else {
            pending.data[pending.cursor..].to_vec()
        };
        Some(Frame::Stream {
            id,
            offset,
            fin: pending.fin,
            data,
        })
    }

    /// Some stream waits only for its turn, not for the peer.
    pub(super) fn has_turn(&self) -> bool {
        self.turns.iter().any(|id| {
            self.streams
                .get(id)
                .is_some_and(|pending| pending.turn == Turn::Queued)
        })
    }

    /// The stream whose turn it is waits until the peer raises its flow control limit.
    pub(super) fn wait_for_credit(&mut self, id: u64) {
        debug_assert_eq!(self.turns.front(), Some(&id));
        if let Some(pending) = self.streams.get_mut(&id) {
            self.turns.pop_front();
            pending.turn = Turn::Credit;
        }
    }

    /// The stream whose turn it is waits until the peer allows more of this side's streams.
    pub(super) fn wait_for_streams(&mut self, id: u64) {
        debug_assert_eq!(self.turns.front(), Some(&id));
        if let Some(pending) = self.streams.get_mut(&id) {
            self.turns.pop_front();
            pending.turn = Turn::Streams;
            self.over_limit[kind(id)].insert(id);
        }
    }

    /// The peer raised the stream's flow control limit.
    pub(super) fn credit_raised(&mut self, id: u64) {
        if let Some(pending) = self
            .streams
            .get_mut(&id)
            .filter(|pending| pending.turn == Turn::Credit)
        {
            pending.turn = Turn::Queued;
            self.turns.push_back(id);
        }
    }

    /// The peer allows this side's streams of the kind numbered below `max`.
    pub(super) fn streams_raised(&mut self, uni: bool, max: u64) {
        let waiting = &mut self.over_limit[usize::from(uni)];
        while let Some(id) = waiting.first().copied().filter(|&id| id >> 2 < max) {
            waiting.pop_first();
            if let Some(pending) = self.streams.get_mut(&id) {
                pending.turn = Turn::Queued;
                self.turns.push_back(id);
            }
        }
        if waiting.is_empty() {
            *waiting = BTreeSet::new();
        }
    }

    /// Every limit may have changed, as when the peer's transport parameters arrive, so every
    /// waiting stream looks again.
    pub(super) fn limits_changed(&mut self, max_streams_bidi: u64, max_streams_uni: u64) {
        for (&id, pending) in self.streams.iter_mut() {
            if pending.turn == Turn::Credit {
                pending.turn = Turn::Queued;
                self.turns.push_back(id);
            }
        }
        self.streams_raised(false, max_streams_bidi);
        self.streams_raised(true, max_streams_uni);
    }

    /// Drops the stream's data, as when the peer stops the stream.
    pub(super) fn stop(&mut self, id: u64) {
        let Some(pending) = self.streams.get_mut(&id) else {
            return;
        };
        self.heap -= pending.data.capacity();
        match pending.turn {
            Turn::Queued => {
                pending.data = Vec::new();
                pending.cursor = 0;
                pending.turn = Turn::Gone;
            }
            Turn::Gone => {}
            Turn::Credit => {
                self.streams.remove(&id);
            }
            Turn::Streams => {
                let waiting = &mut self.over_limit[kind(id)];
                waiting.remove(&id);
                if waiting.is_empty() {
                    *waiting = BTreeSet::new();
                }
                self.streams.remove(&id);
            }
        }
    }

    /// Drops the data of a stream over the peer's stream limit, and keeps the stream to reset with
    /// `error_code` once the limit covers it.
    pub(super) fn abandon(&mut self, id: u64, error_code: u64) {
        self.stop(id);
        self.abandoned[kind(id)].insert(id, error_code);
    }

    /// A stream given up while over the limit that the peer's limit `max` on its kind now covers,
    /// with the code to reset it with.
    pub(super) fn take_abandoned(&mut self, uni: bool, max: u64) -> Option<(u64, u64)> {
        let abandoned = &mut self.abandoned[usize::from(uni)];
        let first = abandoned
            .first_entry()
            .filter(|first| *first.key() >> 2 < max)?;
        let taken = first.remove_entry();
        if abandoned.is_empty() {
            *abandoned = BTreeMap::new();
        }
        Some(taken)
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Index into `over_limit`.
fn kind(id: u64) -> usize {
    usize::from(id & 0x02 != 0)
}

#[cfg(test)]
mod tests;
