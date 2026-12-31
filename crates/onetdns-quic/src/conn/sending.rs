//! Frames are cut as packets are built, so limits raised a byte at a time cost packets.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem::size_of;

use onetdns_core::memory::CountedMap;

use super::memory::btree_retained_bytes;
use super::queue::StreamRange;
use crate::frame;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Turn {
    Idle,
    Queued,
    Credit,
    Streams,
    Gone,
}

pub(super) struct SendStream {
    base: u64,
    data: Vec<u8>,
    cursor: usize,
    /// The FIN counts as one.
    owed: usize,
    peer_max: u64,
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

    /// RFC 9000: the final size of a stream reset now.
    fn sent(&self) -> u64 {
        self.base + self.cursor as u64
    }

    pub(super) fn has_unsent(&self) -> bool {
        self.cursor < self.data.len() || (self.fin && !self.fin_sent)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Next {
    pub(super) id: u64,
    pub(super) offset: u64,
    pub(super) remaining: usize,
    pub(super) peer_max: u64,
}

#[derive(Default)]
struct Turns {
    order: VecDeque<u64>,
    queued: usize,
    waiting: usize,
}

impl Turns {
    fn join(&mut self, id: u64, stream: &mut SendStream) {
        if stream.turn != Turn::Idle {
            self.waiting -= 1;
        }
        stream.turn = Turn::Queued;
        self.order.push_back(id);
        self.queued += 1;
    }

    fn leave(&mut self, stream: &mut SendStream, turn: Turn) {
        if turn != Turn::Idle {
            self.waiting += 1;
        }
        stream.turn = turn;
        self.order.pop_front();
        self.queued -= 1;
    }
}

#[derive(Default)]
pub(super) struct SendStreams {
    streams: CountedMap<u64, SendStream>,
    turns: Turns,
    /// Bidirectional, then unidirectional; replaced once empty, as a tree keeps its root leaf.
    over_limit: [BTreeSet<u64>; 2],
    /// The peer opens such a stream when it sees a later one, so it must still be ended.
    abandoned: [BTreeMap<u64, u64>; 2],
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

    pub(super) fn has_unsent(&self) -> bool {
        self.turns.queued + self.turns.waiting > 0
    }

    pub(super) fn has_turn(&self) -> bool {
        self.turns.queued > 0
    }

    pub(super) fn get(&self, id: u64) -> Option<&SendStream> {
        self.streams.get(&id)
    }

    pub(super) fn peer_max(&self, id: u64) -> u64 {
        self.streams.get(&id).map_or(0, |stream| stream.peer_max)
    }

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

    pub(super) fn wait_for_credit(&mut self, id: u64) {
        debug_assert_eq!(self.turns.order.front(), Some(&id));
        if let Some(stream) = self.streams.get_mut(&id) {
            self.turns.leave(stream, Turn::Credit);
        }
    }

    pub(super) fn wait_for_streams(&mut self, id: u64) {
        debug_assert_eq!(self.turns.order.front(), Some(&id));
        if let Some(stream) = self.streams.get_mut(&id) {
            self.turns.leave(stream, Turn::Streams);
            self.over_limit[kind(id)].insert(id);
        }
    }

    /// A DNS message is of use only whole, so a stream keeps the turn while data remains.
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

    pub(super) fn raise_limit(&mut self, id: u64, max: u64) {
        let stream = self.streams.entry(id).or_insert(SendStream::NEW);
        stream.peer_max = max;
        if stream.turn == Turn::Credit {
            self.turns.join(id, stream);
        }
    }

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

    pub(super) fn limits_changed(&mut self, max_streams_bidi: u64, max_streams_uni: u64) {
        for (&id, stream) in self.streams.iter_mut() {
            if stream.turn == Turn::Credit {
                self.turns.join(id, stream);
            }
        }
        self.streams_raised(false, max_streams_bidi);
        self.streams_raised(true, max_streams_uni);
    }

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

    pub(super) fn abandon(&mut self, id: u64, error_code: u64) {
        self.stop(id);
        self.abandoned[kind(id)].insert(id, error_code);
    }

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

    pub(super) fn rest(&mut self) {
        if self.streams.is_empty() && self.abandoned.iter().all(BTreeMap::is_empty) {
            self.clear();
        } else if self.turns.order.is_empty() {
            self.turns.order = VecDeque::new();
        }
    }
}

fn kind(id: u64) -> usize {
    usize::from(id & 0x02 != 0)
}

#[cfg(test)]
#[path = "../../tests/unit/conn/sending.rs"]
mod tests;
