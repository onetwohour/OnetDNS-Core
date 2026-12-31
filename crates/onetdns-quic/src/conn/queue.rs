//! A peer that withholds ACKs fills these, so nothing that runs per packet may walk them.

use std::collections::VecDeque;
use std::mem::size_of;
use std::ops::Range;

use onetdns_core::memory::queue_room;

use crate::frame::Frame;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StreamRange {
    pub(super) id: u64,
    pub(super) offset: u64,
    pub(super) len: usize,
    pub(super) fin: bool,
}

impl StreamRange {
    pub(super) fn split_off(&mut self, n: usize) -> StreamRange {
        let rest = StreamRange {
            offset: self.offset + n as u64,
            len: self.len - n,
            ..*self
        };
        self.len = n;
        self.fin = false;
        rest
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum OutFrame {
    Frame(Frame),
    Stream(StreamRange),
}

impl From<Frame> for OutFrame {
    fn from(frame: Frame) -> Self {
        OutFrame::Frame(frame)
    }
}

impl From<StreamRange> for OutFrame {
    fn from(range: StreamRange) -> Self {
        OutFrame::Stream(range)
    }
}

fn frame_heap(frame: &OutFrame) -> usize {
    match frame {
        OutFrame::Frame(Frame::Ack { ranges, .. }) => ranges.capacity() * size_of::<(u64, u64)>(),
        OutFrame::Frame(Frame::Crypto { data, .. }) => data.capacity(),
        OutFrame::Frame(Frame::ConnectionClose { reason, .. }) => reason.capacity(),
        _ => 0,
    }
}

/// A newer PATH_RESPONSE supersedes too: this connection has one path.
fn supersedes(new: &Frame, queued: &OutFrame) -> bool {
    let OutFrame::Frame(queued) = queued else {
        return false;
    };
    match (new, queued) {
        (Frame::MaxData(_), Frame::MaxData(_))
        | (Frame::PathResponse(_), Frame::PathResponse(_)) => true,
        (Frame::MaxStreams { uni: a, .. }, Frame::MaxStreams { uni: b, .. }) => a == b,
        (Frame::MaxStreamData { id: a, .. }, Frame::MaxStreamData { id: b, .. }) => a == b,
        _ => false,
    }
}

#[derive(Default, Clone)]
pub(super) struct FrameQueue {
    frames: VecDeque<OutFrame>,
    heap: usize,
}

impl FrameQueue {
    pub(super) fn push(&mut self, frame: impl Into<OutFrame>) {
        let frame = frame.into();
        self.heap += frame_heap(&frame);
        self.frames.push_back(frame);
    }

    pub(super) fn push_front(&mut self, frame: OutFrame) {
        self.heap += frame_heap(&frame);
        self.frames.push_front(frame);
    }

    pub(super) fn pop_front(&mut self) -> Option<OutFrame> {
        let frame = self.frames.pop_front()?;
        self.heap -= frame_heap(&frame);
        Some(frame)
    }

    pub(super) fn append(&mut self, other: &mut FrameQueue) {
        self.heap += std::mem::take(&mut other.heap);
        self.frames.append(&mut other.frames);
    }

    /// Walks the queue, so only for one that holds a frame per limit.
    pub(super) fn supersede(&mut self, frame: Frame) {
        match self
            .frames
            .iter_mut()
            .find(|queued| supersedes(&frame, queued))
        {
            Some(queued) => {
                let frame = OutFrame::Frame(frame);
                self.heap = self.heap - frame_heap(queued) + frame_heap(&frame);
                *queued = frame;
            }
            None => self.push(frame),
        }
    }

    pub(super) fn clear(&mut self) {
        self.frames.clear();
        self.heap = 0;
    }

    pub(super) fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub(super) fn rest(&mut self) {
        if self.is_empty() {
            *self = FrameQueue::default();
        }
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.frames.capacity() * size_of::<OutFrame>() + self.heap
    }
}

impl<T: Into<OutFrame>> Extend<T> for FrameQueue {
    fn extend<I: IntoIterator<Item = T>>(&mut self, frames: I) {
        for frame in frames {
            self.push(frame);
        }
    }
}

impl<T: Into<OutFrame>> FromIterator<T> for FrameQueue {
    fn from_iter<I: IntoIterator<Item = T>>(frames: I) -> Self {
        let mut queue = FrameQueue::default();
        queue.extend(frames);
        queue
    }
}

pub(super) struct SentPacket {
    pub(super) pn: u64,
    pub(super) time_ms: u64,
    pub(super) size: u64,
    pub(super) frames: Range<u64>,
}

enum Slot {
    Live(SentPacket),
    Gone(u64),
}

impl Slot {
    fn pn(&self) -> u64 {
        match self {
            Slot::Live(packet) => packet.pn,
            Slot::Gone(pn) => *pn,
        }
    }

    fn live(&self) -> Option<&SentPacket> {
        match self {
            Slot::Live(packet) => Some(packet),
            Slot::Gone(_) => None,
        }
    }
}

/// One queue for the frames of all packets, so a packet allocates nothing of its own.
#[derive(Default)]
pub(super) struct SentPackets {
    slots: VecDeque<Slot>,
    frames: VecDeque<Option<OutFrame>>,
    /// Frame `n` lies at `n - dropped`.
    dropped: u64,
    building: u64,
    live: usize,
    heap: usize,
    in_flight: u64,
}

pub(super) struct Taken<'a> {
    frames: std::collections::vec_deque::IterMut<'a, Option<OutFrame>>,
    heap: &'a mut usize,
}

impl Iterator for Taken<'_> {
    type Item = OutFrame;

    fn next(&mut self) -> Option<OutFrame> {
        let frame = self.frames.find_map(Option::take)?;
        *self.heap -= frame_heap(&frame);
        Some(frame)
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        self.for_each(drop);
    }
}

impl SentPackets {
    pub(super) const ONE_RANGE_BYTES: usize = size_of::<Slot>() + size_of::<Option<OutFrame>>();

    pub(super) fn keep(&mut self, frame: OutFrame) {
        self.heap += frame_heap(&frame);
        self.frames.push_back(Some(frame));
    }

    pub(super) fn building(&self) -> impl Iterator<Item = &OutFrame> {
        let start = (self.building - self.dropped) as usize;
        self.frames.range(start..).flatten()
    }

    /// Packet numbers only grow, so the list stays sorted.
    pub(super) fn push(&mut self, pn: u64, time_ms: u64, size: u64) {
        debug_assert!(self.slots.back().is_none_or(|slot| slot.pn() < pn));
        let end = self.dropped + self.frames.len() as u64;
        let frames = std::mem::replace(&mut self.building, end)..end;
        self.live += 1;
        self.in_flight += size;
        self.slots.push_back(Slot::Live(SentPacket {
            pn,
            time_ms,
            size,
            frames,
        }));
    }

    pub(super) fn is_empty(&self) -> bool {
        self.live == 0
    }

    pub(super) fn in_flight(&self) -> u64 {
        self.in_flight
    }

    pub(super) fn up_to(&self, largest: u64) -> impl Iterator<Item = &SentPacket> {
        self.slots
            .iter()
            .take_while(move |slot| slot.pn() <= largest)
            .filter_map(Slot::live)
    }

    pub(super) fn remove_range(
        &mut self,
        low: u64,
        high: u64,
        mut removed: impl FnMut(SentPacket, Taken<'_>),
    ) {
        let start = self.slots.partition_point(|slot| slot.pn() < low);
        for index in start..self.slots.len() {
            if self.slots[index].pn() > high {
                break;
            }
            if let Some(packet) = self.take(index) {
                let frames = self.take_frames(&packet.frames);
                removed(packet, frames);
            }
        }
        self.trim();
    }

    pub(super) fn remove_lost(
        &mut self,
        largest: u64,
        mut lost: impl FnMut(&SentPacket) -> bool,
        mut removed: impl FnMut(SentPacket, Taken<'_>),
    ) {
        for index in 0..self.slots.len() {
            let slot = &self.slots[index];
            if slot.pn() > largest {
                break;
            }
            if slot.live().is_some_and(&mut lost) {
                if let Some(packet) = self.take(index) {
                    let frames = self.take_frames(&packet.frames);
                    removed(packet, frames);
                }
            }
        }
        self.trim();
    }

    pub(super) fn requeue_oldest(
        &mut self,
        out: &mut FrameQueue,
        mut more: impl FnMut(u64) -> bool,
        keep: impl Fn(&OutFrame) -> bool,
    ) {
        for index in 0..self.slots.len() {
            let Slot::Live(packet) = &mut self.slots[index] else {
                continue;
            };
            if packet.frames.is_empty() {
                continue;
            }
            if !more(packet.size) {
                break;
            }
            let frames = std::mem::replace(&mut packet.frames, 0..0);
            out.extend(self.take_frames(&frames).filter(&keep));
        }
        self.trim();
    }

    pub(super) fn clear(&mut self) {
        *self = SentPackets::default();
    }

    pub(super) fn rest(&mut self) {
        if self.is_empty() {
            self.clear();
        }
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.slots.capacity() * size_of::<Slot>()
            + self.frames.capacity() * size_of::<Option<OutFrame>>()
            + self.heap
    }

    fn take(&mut self, index: usize) -> Option<SentPacket> {
        let slot = &mut self.slots[index];
        let pn = slot.pn();
        let Slot::Live(packet) = std::mem::replace(slot, Slot::Gone(pn)) else {
            return None;
        };
        self.live -= 1;
        self.in_flight -= packet.size;
        Some(packet)
    }

    fn take_frames(&mut self, frames: &Range<u64>) -> Taken<'_> {
        let at = self.at(frames);
        Taken {
            frames: self.frames.range_mut(at),
            heap: &mut self.heap,
        }
    }

    /// A packet's frames stay until it leaves, so none of them is gone from the front.
    fn at(&self, frames: &Range<u64>) -> Range<usize> {
        if frames.is_empty() {
            return 0..0;
        }
        (frames.start - self.dropped) as usize..(frames.end - self.dropped) as usize
    }

    fn trim(&mut self) {
        while matches!(self.slots.front(), Some(Slot::Gone(_))) {
            self.slots.pop_front();
        }
        while matches!(self.slots.back(), Some(Slot::Gone(_))) {
            self.slots.pop_back();
        }
        if let Some(room) = queue_room(self.slots.len(), self.slots.capacity()) {
            self.slots.shrink_to(room);
        }
        while matches!(self.frames.front(), Some(None)) {
            self.frames.pop_front();
            self.dropped += 1;
        }
        if let Some(room) = queue_room(self.frames.len(), self.frames.capacity()) {
            self.frames.shrink_to(room);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/queue.rs"]
mod tests;
