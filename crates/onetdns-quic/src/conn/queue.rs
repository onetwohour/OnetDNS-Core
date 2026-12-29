//! What the send side holds once data is framed: frames waiting to go out, and packets awaiting
//! acknowledgment. Each container counts the memory it holds as entries come and go. A peer that
//! withholds acknowledgments can leave tens of thousands of entries here, so nothing that runs per
//! packet, per frame or per answer may walk them.

use std::collections::VecDeque;
use std::mem::size_of;
use std::ops::Range;

use onetdns_core::memory::queue_room;

use crate::frame::Frame;

/// The stream data a STREAM frame carries, by where it lies in its stream. The data stays with the
/// stream until the peer acknowledges it, and a lost range is read from there again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StreamRange {
    pub(super) id: u64,
    pub(super) offset: u64,
    pub(super) len: usize,
    pub(super) fin: bool,
}

impl StreamRange {
    /// Keeps the first `n` bytes and returns the rest, which takes the FIN.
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

/// A frame waiting to go out, or kept with its packet until the peer acknowledges it.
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

/// Heap the frame owns, by capacity.
fn frame_heap(frame: &OutFrame) -> usize {
    match frame {
        OutFrame::Frame(Frame::Ack { ranges, .. }) => ranges.capacity() * size_of::<(u64, u64)>(),
        OutFrame::Frame(Frame::Crypto { data, .. }) => data.capacity(),
        OutFrame::Frame(Frame::ConnectionClose { reason, .. }) => reason.capacity(),
        OutFrame::Frame(Frame::NewConnectionId { cid, .. }) => cid.capacity(),
        _ => 0,
    }
}

/// Whether `new` makes `queued` stale: a newer limit of the same kind, or a newer PATH_RESPONSE on
/// this connection's single path.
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

/// Frames in the order they go out.
#[derive(Default, Clone)]
pub(super) struct FrameQueue {
    frames: VecDeque<OutFrame>,
    /// Heap the queued frames own.
    heap: usize,
}

impl FrameQueue {
    pub(super) fn push(&mut self, frame: impl Into<OutFrame>) {
        let frame = frame.into();
        self.heap += frame_heap(&frame);
        self.frames.push_back(frame);
    }

    /// Puts back a frame taken from the front.
    pub(super) fn push_front(&mut self, frame: OutFrame) {
        self.heap += frame_heap(&frame);
        self.frames.push_front(frame);
    }

    pub(super) fn pop_front(&mut self) -> Option<OutFrame> {
        let frame = self.frames.pop_front()?;
        self.heap -= frame_heap(&frame);
        Some(frame)
    }

    /// Moves the frames of `other` behind these.
    pub(super) fn append(&mut self, other: &mut FrameQueue) {
        self.heap += std::mem::take(&mut other.heap);
        self.frames.append(&mut other.frames);
    }

    /// Replaces the queued frame `frame` makes stale, or appends it. Walks the queue, so it is
    /// for a queue of limits, which holds one frame per limit.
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

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.frames.len()
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> std::collections::vec_deque::Iter<'_, OutFrame> {
        self.frames.iter()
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

/// Kept until acknowledged or declared lost.
pub(super) struct SentPacket {
    pub(super) pn: u64,
    pub(super) time_ms: u64,
    /// Counted as bytes in flight.
    pub(super) size: u64,
    /// The frames it would resend if lost, numbered as the list kept them; none once a PTO moved
    /// them.
    pub(super) frames: Range<u64>,
}

enum Slot {
    Live(SentPacket),
    /// Acknowledged or lost; the number keeps the list searchable.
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

/// Packets awaiting acknowledgment, in packet number order, and the frames they would resend. A
/// packet acknowledged or lost leaves a hole that goes once it reaches either end. Loss detection
/// after an acknowledgment clears every packet a few numbers below it, so holes stay next to the
/// largest acknowledged packet, and an acknowledged range costs a search rather than a pass over
/// every packet in flight. The frames of all packets lie in one queue in the order they were kept,
/// so a packet allocates nothing of its own; a leaving packet's frames are taken, and the places
/// they leave go once they reach the front.
#[derive(Default)]
pub(super) struct SentPackets {
    slots: VecDeque<Slot>,
    frames: VecDeque<Option<OutFrame>>,
    /// Frames gone from the front, so frame `n` lies at `n - dropped`.
    dropped: u64,
    /// The first frame of the packet being built; those before it belong to listed packets.
    building: u64,
    live: usize,
    /// Heap the kept frames own.
    heap: usize,
    /// Sizes of the live packets.
    in_flight: u64,
}

/// The frames of a packet that left the list, each taken as it is read; those not read go too.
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
    /// What a packet carrying one range of stream data keeps at the least: its slot and that range,
    /// each in a full queue.
    pub(super) const ONE_RANGE_BYTES: usize = size_of::<Slot>() + size_of::<Option<OutFrame>>();

    /// Keeps `frame` to resend if the packet being built is lost.
    pub(super) fn keep(&mut self, frame: OutFrame) {
        self.heap += frame_heap(&frame);
        self.frames.push_back(Some(frame));
    }

    /// The frames kept for the packet being built.
    pub(super) fn building(&self) -> impl Iterator<Item = &OutFrame> {
        let start = (self.building - self.dropped) as usize;
        self.frames.range(start..).flatten()
    }

    /// Lists the packet being built with the frames kept since the last. Packet numbers only grow,
    /// so the list stays sorted.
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

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.live
    }

    pub(super) fn in_flight(&self) -> u64 {
        self.in_flight
    }

    /// Oldest first.
    #[cfg(test)]
    pub(super) fn iter(&self) -> impl Iterator<Item = &SentPacket> {
        self.slots.iter().filter_map(Slot::live)
    }

    /// The frames `packet` would resend.
    #[cfg(test)]
    pub(super) fn frames_of(&self, packet: &SentPacket) -> impl Iterator<Item = &OutFrame> {
        self.frames.range(self.at(&packet.frames)).flatten()
    }

    /// The frames all listed packets would resend, oldest first.
    #[cfg(test)]
    pub(super) fn kept(&self) -> impl Iterator<Item = &OutFrame> {
        self.frames.iter().flatten()
    }

    #[cfg(test)]
    pub(super) fn push_with(
        &mut self,
        pn: u64,
        time_ms: u64,
        size: u64,
        frames: impl IntoIterator<Item = OutFrame>,
    ) {
        frames.into_iter().for_each(|frame| self.keep(frame));
        self.push(pn, time_ms, size);
    }

    /// Those numbered up to `largest`, oldest first.
    pub(super) fn up_to(&self, largest: u64) -> impl Iterator<Item = &SentPacket> {
        self.slots
            .iter()
            .take_while(move |slot| slot.pn() <= largest)
            .filter_map(Slot::live)
    }

    /// Removes those numbered `low..=high` and hands each to `removed` with its frames.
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

    /// Removes those numbered up to `largest` that `lost` picks and hands each to `removed` with
    /// its frames.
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

    /// Moves the frames `keep` picks from the oldest packets that still carry some into `out`,
    /// while `more` accepts the packet's size, and drops the rest. The packets stay, for
    /// acknowledgment and RTT.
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

    /// Where `frames` lie in the queue. A packet's frames stay until it leaves or a PTO moves them,
    /// so none of them is gone from the front.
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
mod tests;
