//! Each stream's sending part, from the data queued until the peer acknowledges it. A packet keeps
//! only the range of stream data it carried, so data is held once however it is cut, and a lost
//! range is read from its stream again. Frames are cut as packets are built, so a peer that raises
//! flow control limits a byte at a time gets one-byte frames only as fast as packets go out, not a
//! frame for every byte it allowed.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem::size_of;

use onetdns_core::memory::CountedMap;

use super::memory::btree_retained_bytes;
use super::queue::StreamRange;
use crate::frame;

/// Where a stream waits for its turn.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Turn {
    /// Has nothing left to send.
    Idle,
    /// In the turn queue.
    Queued,
    /// Until the peer raises the stream's flow control limit.
    Credit,
    /// Until the peer allows more of this side's streams.
    Streams,
    /// Stopped. Leaves when its place in the turn queue comes first.
    Gone,
}

/// A stream's sending part.
pub(super) struct SendStream {
    /// Stream offset of `data[0]`. The peer has acknowledged everything before it.
    base: u64,
    /// Data sent and not yet acknowledged, then data not yet sent.
    data: Vec<u8>,
    /// Index in `data` of the first byte not yet sent.
    cursor: usize,
    /// Bytes sent and not yet acknowledged, the FIN counting as one.
    owed: usize,
    /// The largest flow control limit the peer's MAX_STREAM_DATA frames gave the stream.
    peer_max: u64,
    /// The last data is queued.
    fin: bool,
    fin_sent: bool,
    turn: Turn,
}

impl SendStream {
    const NEW: SendStream = SendStream {
        base: 0,
        data: Vec::new(),
        cursor: 0,
        owed: 0,
        peer_max: 0,
        fin: false,
        fin_sent: false,
        turn: Turn::Idle,
    };

    /// Stream offset of the next byte to send, which RFC 9000 makes the final size of a stream
    /// reset now.
    fn sent(&self) -> u64 {
        self.base + self.cursor as u64
    }

    /// Data or the FIN not yet sent.
    pub(super) fn has_unsent(&self) -> bool {
        self.cursor < self.data.len() || (self.fin && !self.fin_sent)
    }
}

/// The stream whose turn it is, as [`SendStreams::first_turn`] finds it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Next {
    pub(super) id: u64,
    /// Stream offset of the next byte to send.
    pub(super) offset: u64,
    /// Data bytes left to send; none when only the FIN is.
    pub(super) remaining: usize,
    /// As in [`SendStream`].
    pub(super) peer_max: u64,
}

/// The order the streams with something to send take turns in.
#[derive(Default)]
struct Turns {
    /// IDs of the Queued and Gone streams, one each, in turn order.
    order: VecDeque<u64>,
    /// Queued streams.
    queued: usize,
    /// Streams waiting for a limit.
    waiting: usize,
}

impl Turns {
    /// Gives an idle or waiting stream the last turn.
    fn join(&mut self, id: u64, stream: &mut SendStream) {
        if stream.turn != Turn::Idle {
            self.waiting -= 1;
        }
        stream.turn = Turn::Queued;
        self.order.push_back(id);
        self.queued += 1;
    }

    /// The stream whose turn it is leaves the queue, to wait for a limit or as it has sent all.
    fn leave(&mut self, stream: &mut SendStream, turn: Turn) {
        if turn != Turn::Idle {
            self.waiting += 1;
        }
        stream.turn = turn;
        self.order.pop_front();
        self.queued -= 1;
    }
}

/// Every stream with a sending part, and the order the streams with something to send take turns
/// in. A stream waiting for a limit leaves the turn queue until the peer raises that limit, so
/// building a packet never looks at it.
#[derive(Default)]
pub(super) struct SendStreams {
    streams: CountedMap<u64, SendStream>,
    turns: Turns,
    /// This side's streams over the peer's stream limit: bidirectional, then unidirectional. This
    /// tree and the next are replaced once empty, as an emptied tree keeps its root leaf.
    over_limit: [BTreeSet<u64>; 2],
    /// Streams given up while over the limit, by kind as in `over_limit`, with the code each is
    /// reset with once the limit covers it. The peer opens such a stream when it sees a later one,
    /// so it must still be ended.
    abandoned: [BTreeMap<u64, u64>; 2],
    /// Heap the streams' data owns.
    heap: usize,
}

impl SendStreams {
    pub(super) fn retained_bytes(&self) -> usize {
        self.streams.held()
            + self.turns.order.capacity() * size_of::<u64>()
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

    /// Some stream has data or its FIN to send, now or once the peer raises a limit.
    pub(super) fn has_unsent(&self) -> bool {
        self.turns.queued + self.turns.waiting > 0
    }

    /// Some stream has data or its FIN to send without waiting for the peer.
    pub(super) fn has_turn(&self) -> bool {
        self.turns.queued > 0
    }

    pub(super) fn get(&self, id: u64) -> Option<&SendStream> {
        self.streams.get(&id)
    }

    /// As in [`SendStream`], 0 for a stream without a sending part.
    pub(super) fn peer_max(&self, id: u64) -> u64 {
        self.streams.get(&id).map_or(0, |stream| stream.peer_max)
    }

    /// Queues `data` after what the stream has queued, and its FIN if `fin`. A stream that had
    /// sent everything takes the last turn.
    pub(super) fn add(&mut self, id: u64, data: Vec<u8>, fin: bool) {
        let stream = self.streams.entry(id).or_insert(SendStream::NEW);
        debug_assert!(stream.turn != Turn::Gone && !stream.fin);
        self.heap -= stream.data.capacity();
        if stream.data.is_empty() {
            stream.data = data;
        } else {
            stream.data.extend_from_slice(&data);
        }
        self.heap += stream.data.capacity();
        stream.fin = fin;
        if stream.turn == Turn::Idle && stream.has_unsent() {
            self.turns.join(id, stream);
        }
    }

    /// The stream whose turn it is. It keeps the turn until it waits or has sent everything.
    pub(super) fn first_turn(&mut self) -> Option<Next> {
        while let Some(&id) = self.turns.order.front() {
            match self.streams.get(&id) {
                Some(stream) if stream.turn == Turn::Queued => {
                    return Some(Next {
                        id,
                        offset: stream.sent(),
                        remaining: stream.data.len() - stream.cursor,
                        peer_max: stream.peer_max,
                    });
                }
                _ => {
                    self.streams.remove(&id);
                }
            }
            self.turns.order.pop_front();
        }
        None
    }

    /// The stream whose turn it is waits until the peer raises its flow control limit.
    pub(super) fn wait_for_credit(&mut self, id: u64) {
        debug_assert_eq!(self.turns.order.front(), Some(&id));
        if let Some(stream) = self.streams.get_mut(&id) {
            self.turns.leave(stream, Turn::Credit);
        }
    }

    /// The stream whose turn it is waits until the peer allows more of this side's streams.
    pub(super) fn wait_for_streams(&mut self, id: u64) {
        debug_assert_eq!(self.turns.order.front(), Some(&id));
        if let Some(stream) = self.streams.get_mut(&id) {
            self.turns.leave(stream, Turn::Streams);
            self.over_limit[kind(id)].insert(id);
        }
    }

    /// Writes to `out` a STREAM frame of the next `len` bytes of the stream whose turn it is, at
    /// most what remains, with the FIN after the last of them, and returns the range it carries.
    /// The stream keeps the turn while data remains: a DNS message is of use only whole, so taking
    /// turns would only make every answer arrive later.
    pub(super) fn send(&mut self, id: u64, len: usize, out: &mut Vec<u8>) -> Option<StreamRange> {
        debug_assert_eq!(self.turns.order.front(), Some(&id));
        let stream = self.streams.get_mut(&id)?;
        let offset = stream.sent();
        let len = len.min(stream.data.len() - stream.cursor);
        let end = stream.cursor + len;
        let fin = stream.fin && end == stream.data.len();
        frame::encode_stream(out, id, offset, fin, &stream.data[stream.cursor..end]);
        stream.cursor = end;
        stream.owed += len + usize::from(fin);
        stream.fin_sent |= fin;
        if !stream.has_unsent() {
            self.turns.leave(stream, Turn::Idle);
        }
        Some(StreamRange {
            id,
            offset,
            len,
            fin,
        })
    }

    /// The peer raised the stream's flow control limit to `max`. A stream waiting on it takes its
    /// turn again.
    pub(super) fn raise_limit(&mut self, id: u64, max: u64) {
        let stream = self.streams.entry(id).or_insert(SendStream::NEW);
        stream.peer_max = max;
        if stream.turn == Turn::Credit {
            self.turns.join(id, stream);
        }
    }

    /// The peer allows this side's streams of the kind numbered below `max`.
    pub(super) fn streams_raised(&mut self, uni: bool, max: u64) {
        let over_limit = &mut self.over_limit[usize::from(uni)];
        while let Some(id) = over_limit.first().copied().filter(|&id| id >> 2 < max) {
            over_limit.pop_first();
            if let Some(stream) = self.streams.get_mut(&id) {
                self.turns.join(id, stream);
            }
        }
        if over_limit.is_empty() {
            *over_limit = BTreeSet::new();
        }
    }

    /// Every limit may have changed, as when the peer's transport parameters arrive, so every
    /// waiting stream looks again.
    pub(super) fn limits_changed(&mut self, max_streams_bidi: u64, max_streams_uni: u64) {
        for (&id, stream) in self.streams.iter_mut() {
            if stream.turn == Turn::Credit {
                self.turns.join(id, stream);
            }
        }
        self.streams_raised(false, max_streams_bidi);
        self.streams_raised(true, max_streams_uni);
    }

    /// Drops the stream, as when the peer stops it or this side resets it, and returns its final
    /// size.
    pub(super) fn stop(&mut self, id: u64) -> u64 {
        let Some(stream) = self.streams.get_mut(&id) else {
            return 0;
        };
        let final_size = stream.sent();
        self.heap -= stream.data.capacity();
        match stream.turn {
            Turn::Queued => {
                *stream = SendStream {
                    turn: Turn::Gone,
                    ..SendStream::NEW
                };
                self.turns.queued -= 1;
            }
            Turn::Gone => {}
            turn => {
                if turn == Turn::Streams {
                    let over_limit = &mut self.over_limit[kind(id)];
                    over_limit.remove(&id);
                    if over_limit.is_empty() {
                        *over_limit = BTreeSet::new();
                    }
                }
                if turn != Turn::Idle {
                    self.turns.waiting -= 1;
                }
                self.streams.remove(&id);
            }
        }
        final_size
    }

    /// Drops a stream over the peer's stream limit, and keeps it to reset with `error_code` once
    /// the limit covers it.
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

    /// The peer acknowledged `range`. Once it has everything sent and nothing is left to send, a
    /// stream that sent its FIN ends, and one that did not drops its data.
    pub(super) fn acked(&mut self, range: &StreamRange) {
        let Some(stream) = self
            .streams
            .get_mut(&range.id)
            .filter(|stream| stream.turn != Turn::Gone)
        else {
            return;
        };
        stream.owed -= range.len + usize::from(range.fin);
        if stream.owed > 0 || stream.has_unsent() {
            return;
        }
        self.heap -= stream.data.capacity();
        if stream.fin {
            self.streams.remove(&range.id);
        } else {
            stream.base = stream.sent();
            stream.data = Vec::new();
            stream.cursor = 0;
        }
    }

    /// The data of a lost `range`, or None once its stream is stopped.
    pub(super) fn resend(&self, range: &StreamRange) -> Option<&[u8]> {
        let stream = self
            .streams
            .get(&range.id)
            .filter(|stream| stream.turn != Turn::Gone)?;
        let start = usize::try_from(range.offset.checked_sub(stream.base)?).ok()?;
        stream.data.get(start..start.checked_add(range.len)?)
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    /// Gives back the room of what has emptied. Every stream in the turn queue has an entry.
    pub(super) fn rest(&mut self) {
        if self.streams.is_empty() && self.abandoned.iter().all(BTreeMap::is_empty) {
            self.clear();
        } else if self.turns.order.is_empty() {
            self.turns.order = VecDeque::new();
        }
    }
}

/// Index into `over_limit`.
fn kind(id: u64) -> usize {
    usize::from(id & 0x02 != 0)
}

#[cfg(test)]
#[path = "../../tests/unit/conn/sending.rs"]
mod tests;
