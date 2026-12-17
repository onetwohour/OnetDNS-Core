//! What the send side holds: stream data not yet framed, frames waiting to go out, and packets
//! awaiting acknowledgment. Each container counts the memory it holds as entries come and go. A
//! peer that withholds acknowledgments can leave tens of thousands of entries here, so nothing
//! that runs per packet, per frame or per answer may walk them.

use std::collections::VecDeque;
use std::mem::size_of;

use crate::frame::Frame;

/// Heap the frame owns, by capacity.
fn frame_heap(frame: &Frame) -> usize {
    match frame {
        Frame::Ack { ranges, .. } => ranges.capacity() * size_of::<(u64, u64)>(),
        Frame::Crypto { data, .. } | Frame::Stream { data, .. } => data.capacity(),
        Frame::ConnectionClose { reason, .. } => reason.capacity(),
        Frame::NewConnectionId { cid, .. } => cid.capacity(),
        _ => 0,
    }
}

/// Heap a packet's frame list owns: its slots and what each frame owns.
fn frames_heap(frames: &[Frame], capacity: usize) -> usize {
    frames
        .iter()
        .fold(capacity * size_of::<Frame>(), |total, frame| {
            total + frame_heap(frame)
        })
}

/// Whether `new` makes `queued` stale: a newer limit of the same kind, or a newer PATH_RESPONSE on
/// this connection's single path.
fn supersedes(new: &Frame, queued: &Frame) -> bool {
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
    frames: VecDeque<Frame>,
    /// Heap the queued frames own.
    heap: usize,
}

impl FrameQueue {
    pub(super) fn push(&mut self, frame: Frame) {
        self.heap += frame_heap(&frame);
        self.frames.push_back(frame);
    }

    /// Puts back a frame taken from the front.
    pub(super) fn push_front(&mut self, frame: Frame) {
        self.heap += frame_heap(&frame);
        self.frames.push_front(frame);
    }

    pub(super) fn pop_front(&mut self) -> Option<Frame> {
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
    pub(super) fn iter(&self) -> std::collections::vec_deque::Iter<'_, Frame> {
        self.frames.iter()
    }

    /// Against the send limit: the entries and what they own, without the spare capacity a
    /// drained queue keeps.
    pub(super) fn charged_bytes(&self) -> usize {
        self.frames.len() * size_of::<Frame>() + self.heap
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.frames.capacity() * size_of::<Frame>() + self.heap
    }
}

impl Extend<Frame> for FrameQueue {
    fn extend<I: IntoIterator<Item = Frame>>(&mut self, frames: I) {
        for frame in frames {
            self.push(frame);
        }
    }
}

impl FromIterator<Frame> for FrameQueue {
    fn from_iter<I: IntoIterator<Item = Frame>>(frames: I) -> Self {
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
    /// Resent if the packet is lost.
    pub(super) frames: Vec<Frame>,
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

/// Packets awaiting acknowledgment, in packet number order. A packet acknowledged or lost leaves a
/// hole that goes once it reaches either end. Loss detection after an acknowledgment clears every
/// packet a few numbers below it, so holes stay next to the largest acknowledged packet, and an
/// acknowledged range costs a search rather than a pass over every packet in flight.
#[derive(Default)]
pub(super) struct SentPackets {
    slots: VecDeque<Slot>,
    live: usize,
    /// Heap the live packets' frame lists own.
    heap: usize,
    /// Sizes of the live packets.
    in_flight: u64,
}

impl SentPackets {
    /// Packet numbers only grow, so the list stays sorted.
    pub(super) fn push(&mut self, packet: SentPacket) {
        debug_assert!(self.slots.back().is_none_or(|slot| slot.pn() < packet.pn));
        self.live += 1;
        self.heap += frames_heap(&packet.frames, packet.frames.capacity());
        self.in_flight += packet.size;
        self.slots.push_back(Slot::Live(packet));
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

    /// Those numbered up to `largest`, oldest first.
    pub(super) fn up_to(&self, largest: u64) -> impl Iterator<Item = &SentPacket> {
        self.slots
            .iter()
            .take_while(move |slot| slot.pn() <= largest)
            .filter_map(Slot::live)
    }

    /// Removes those numbered `low..=high` and hands each to `removed`.
    pub(super) fn remove_range(
        &mut self,
        low: u64,
        high: u64,
        mut removed: impl FnMut(SentPacket),
    ) {
        let start = self.slots.partition_point(|slot| slot.pn() < low);
        for index in start..self.slots.len() {
            if self.slots[index].pn() > high {
                break;
            }
            if let Some(packet) = self.take(index) {
                removed(packet);
            }
        }
        self.trim();
    }

    /// Removes those numbered up to `largest` that `lost` picks and hands each to `removed`.
    pub(super) fn remove_lost(
        &mut self,
        largest: u64,
        mut lost: impl FnMut(&SentPacket) -> bool,
        mut removed: impl FnMut(SentPacket),
    ) {
        for index in 0..self.slots.len() {
            let slot = &self.slots[index];
            if slot.pn() > largest {
                break;
            }
            if slot.live().is_some_and(&mut lost) {
                if let Some(packet) = self.take(index) {
                    removed(packet);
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
        keep: impl Fn(&Frame) -> bool,
    ) {
        for slot in &mut self.slots {
            let Slot::Live(packet) = slot else {
                continue;
            };
            if packet.frames.is_empty() {
                continue;
            }
            if !more(packet.size) {
                break;
            }
            self.heap -= frames_heap(&packet.frames, packet.frames.capacity());
            out.extend(std::mem::take(&mut packet.frames).into_iter().filter(&keep));
        }
    }

    pub(super) fn clear(&mut self) {
        *self = SentPackets::default();
    }

    /// Against the send limit: the slots and what the packets own, without the spare capacity a
    /// drained list keeps.
    pub(super) fn charged_bytes(&self) -> usize {
        self.slots.len() * size_of::<Slot>() + self.heap
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.slots.capacity() * size_of::<Slot>() + self.heap
    }

    fn take(&mut self, index: usize) -> Option<SentPacket> {
        let slot = &mut self.slots[index];
        let pn = slot.pn();
        let Slot::Live(packet) = std::mem::replace(slot, Slot::Gone(pn)) else {
            return None;
        };
        self.live -= 1;
        self.heap -= frames_heap(&packet.frames, packet.frames.capacity());
        self.in_flight -= packet.size;
        Some(packet)
    }

    fn trim(&mut self) {
        while matches!(self.slots.front(), Some(Slot::Gone(_))) {
            self.slots.pop_front();
        }
        while matches!(self.slots.back(), Some(Slot::Gone(_))) {
            self.slots.pop_back();
        }
    }
}

/// Stream data accepted but not yet framed. Waits for flow control credit.
pub(super) struct PendingStreamSend {
    pub(super) id: u64,
    pub(super) offset: u64,
    pub(super) data: Vec<u8>,
    /// Bytes already framed.
    pub(super) cursor: usize,
    pub(super) fin: bool,
    /// Frames each byte becomes: two while a 0-RTT frame also keeps its 1-RTT copy.
    pub(super) copies: usize,
}

impl PendingStreamSend {
    /// Against the send limit while pending.
    pub(super) fn charge(&self) -> usize {
        size_of::<Self>() + self.data.capacity() + self.unframed()
    }

    /// Frame data the rest will become.
    fn unframed(&self) -> usize {
        (self.data.len() - self.cursor) * self.copies
    }
}

/// Stream data accepted but not yet framed, oldest first.
#[derive(Default)]
pub(super) struct PendingSends {
    queue: VecDeque<PendingStreamSend>,
    /// Heap the pending data owns.
    heap: usize,
    /// Frame data the pending data will become.
    unframed: usize,
}

impl PendingSends {
    pub(super) fn push_back(&mut self, pending: PendingStreamSend) {
        self.heap += pending.data.capacity();
        self.unframed += pending.unframed();
        self.queue.push_back(pending);
    }

    pub(super) fn pop_front(&mut self) -> Option<PendingStreamSend> {
        let pending = self.queue.pop_front()?;
        self.heap -= pending.data.capacity();
        self.unframed -= pending.unframed();
        Some(pending)
    }

    pub(super) fn clear(&mut self) {
        self.queue.clear();
        self.heap = 0;
        self.unframed = 0;
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.queue.len()
    }

    #[cfg(test)]
    pub(super) fn front(&self) -> Option<&PendingStreamSend> {
        self.queue.front()
    }

    /// Against the send limit: the entries, the data, and the frames the data will become.
    pub(super) fn charged_bytes(&self) -> usize {
        self.queue.len() * size_of::<PendingStreamSend>() + self.heap + self.unframed
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.queue.capacity() * size_of::<PendingStreamSend>() + self.heap
    }
}

#[cfg(test)]
mod tests;
