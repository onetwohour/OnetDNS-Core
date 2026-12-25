//! Streams: receiving and reassembling data, flow control credit, and queueing data to send.

use std::collections::HashMap;

use super::error::QuicError;
use super::limits::{
    MAX_CONNECTION_REASSEMBLY, MAX_CONNECTION_SEND_BUFFER, MAX_FLOW_CONTROL, MAX_STREAMS_HARD,
    MAX_STREAM_REASSEMBLY,
};
use super::memory::hash_map_entry_bytes;
use super::pending::{PendingSends, PendingStreamSend};
use super::reassembly::Reasm;
use super::{Connection, Role};
use crate::frame::{self, Frame};
use crate::varint;

/// A stream's entry in `send_offsets`, against the send limit.
const OFFSET_ENTRY: usize = hash_map_entry_bytes::<u64, u64>();

#[derive(Default)]
pub(super) struct StreamRecv {
    asm: Reasm,
    /// The data so far, while the stream is taken whole.
    buf: Vec<u8>,
    fin_offset: Option<u64>,
    /// All its data has arrived, and the caller has been told.
    done: bool,
    /// Counted for flow control.
    highest_offset: u64,
    /// Bytes the caller has taken.
    app_consumed: u64,
}

impl StreamRecv {
    /// The data it holds, by capacity.
    fn held(&self) -> usize {
        self.asm.retained_payload_bytes() + self.buf.capacity()
    }
}

impl Connection {
    /// Hands stream data to [`Connection::take_readable`] as it arrives, instead of each stream
    /// whole to [`Connection::take_stream_requests`] once it ends. HTTP/3 reads this way, since its
    /// control streams never end. Called before the first datagram.
    pub fn read_streams_as_they_arrive(&mut self) {
        self.whole_streams = false;
    }

    /// Returns the initial window.
    ///
    /// StreamLimit when the peer opened more streams than allowed; StreamState for a send-only
    /// stream of this side or one of this side's streams not yet opened.
    pub(super) fn recv_stream_properties(&self, id: u64) -> Result<(bool, bool, u64), QuicError> {
        let initiated_by_peer = !self.initiated_locally(id);
        let unidirectional = id & 0x02 != 0;

        if initiated_by_peer {
            self.check_peer_stream_limit(id)?;
        } else if unidirectional || !self.opened_send_ranges.contains(id) {
            return Err(QuicError::StreamState);
        }

        let initial_stream_limit = if unidirectional {
            self.base_tp.initial_max_stream_data_uni
        } else if initiated_by_peer {
            self.base_tp.initial_max_stream_data_bidi_remote
        } else {
            self.base_tp.initial_max_stream_data_bidi_local
        }
        .min(MAX_STREAM_REASSEMBLY);
        let stream_limit = self
            .local_stream_max
            .get(&id)
            .copied()
            .unwrap_or(initial_stream_limit)
            .max(initial_stream_limit);
        Ok((initiated_by_peer, unidirectional, stream_limit))
    }

    fn check_peer_stream_limit(&self, id: u64) -> Result<(), QuicError> {
        let advertised = if id & 0x02 != 0 {
            self.sent_max_streams_uni
        } else {
            self.sent_max_streams_bidi
        };
        if id >> 2 >= advertised {
            return Err(QuicError::StreamLimit);
        }
        Ok(())
    }

    pub(super) fn recv_stream_closed(&self, id: u64) -> bool {
        self.closed_recv_ranges.contains(id)
    }

    fn mark_recv_stream_closed(&mut self, id: u64) {
        self.closed_recv_ranges.insert(id);
    }

    fn ensure_recv_stream_credit(&mut self, id: u64, initial_limit: u64) {
        if self.local_stream_max.contains_key(&id) {
            return;
        }
        let target = initial_limit.max(MAX_STREAM_REASSEMBLY);
        self.local_stream_max.insert(id, target);
        if target > initial_limit {
            self.queue_superseding(Frame::MaxStreamData { id, max: target });
        }
    }

    /// Drops buffered data and settles flow control. Neither DoQ nor DoH3 hands on a request
    /// before its stream ends, so a request reset before then gets no answer, and this side resets
    /// its own sending part with the peer's code. What the stream left for the caller to take is
    /// skipped when taken, since its state is gone.
    pub(super) fn on_reset_stream(
        &mut self,
        id: u64,
        error_code: u64,
        final_size: u64,
    ) -> Result<(), QuicError> {
        if self.recv_stream_closed(id) {
            return Ok(());
        }
        let (_, _, stream_limit) = self.recv_stream_properties(id)?;
        if final_size > stream_limit {
            return Err(QuicError::FlowControl);
        }
        if self.reset_streams.len() >= MAX_STREAMS_HARD {
            return Err(QuicError::StreamLimit);
        }

        let (previous_highest, app_consumed) = self.streams.get(&id).map_or((0, 0), |stream| {
            if stream.fin_offset.is_some_and(|fin| fin != final_size)
                || final_size < stream.highest_offset
            {
                (u64::MAX, 0)
            } else {
                (stream.highest_offset, stream.app_consumed)
            }
        });
        if previous_highest == u64::MAX {
            return Err(QuicError::FinalSize);
        }
        let delta = final_size - previous_highest;
        let next_total = self
            .recv_total_highest
            .checked_add(delta)
            .ok_or(QuicError::FlowControl)?;
        if next_total > self.local_max_data {
            return Err(QuicError::FlowControl);
        }
        self.recv_total_highest = next_total;
        self.recv_buffered = self
            .recv_buffered
            .saturating_sub(previous_highest.saturating_sub(app_consumed));
        self.remove_recv_stream(id);
        self.local_stream_max.remove(&id);
        self.mark_recv_stream_closed(id);
        self.replenish_connection_credit(final_size.saturating_sub(app_consumed));
        let request = !self.initiated_locally(id) && id & 0x02 == 0;
        if request && !self.send_part_ended(id) {
            self.abort_send(id, error_code);
        }
        self.retire_peer_stream(id);
        self.reset_streams.push((id, error_code));
        Ok(())
    }

    /// Answers with RESET_STREAM, even for a peer stream that has carried no data yet.
    pub(super) fn on_stop_sending(&mut self, id: u64, error_code: u64) -> Result<(), QuicError> {
        self.check_send_stream_frame(id)?;
        if self.stopped_send_ranges.contains(id) || self.closed_send_ranges.contains(id) {
            return Ok(());
        }
        let sealed = self.sealed_send_ranges.contains(id);
        self.abort_send(id, error_code);
        if !sealed {
            self.retire_peer_stream(id);
        }
        Ok(())
    }

    /// Ends this side's sending part of stream `id` with RESET_STREAM, for an answer that will
    /// never come. StreamClosed when that part has already ended.
    pub fn reset_stream(&mut self, id: u64, error_code: u64) -> Result<(), QuicError> {
        if self.closed {
            return Err(QuicError::Closed);
        }
        if self.send_part_ended(id) {
            return Err(QuicError::StreamClosed);
        }
        self.check_send_stream(id)?;
        if !self.peer_allows_stream(id) {
            return Err(QuicError::StreamLimit);
        }
        // RESET_STREAM may be the first frame of a stream this side opens.
        if self.initiated_locally(id) {
            self.opened_send_ranges.insert(id);
        }
        self.abort_send(id, error_code);
        self.retire_peer_stream(id);
        Ok(())
    }

    /// Data not yet framed goes now; frames already cut go when next sent or resent, so a packet
    /// full of STOP_SENDING frames walks none of them. RFC 9000 makes the final size the bytes
    /// framed, which the peer counts against flow control, not the bytes queued.
    fn abort_send(&mut self, id: u64, error_code: u64) {
        let queued = self.send_offsets.remove(&id).unwrap_or(0);
        let final_size = self
            .pending_stream_sends
            .get(id)
            .map_or(queued, PendingStreamSend::next_offset);
        self.pending_stream_sends.stop(id);
        self.peer_stream_max.remove(&id);
        self.stopped_send_ranges.insert(id);
        self.out_frames_app.push(Frame::ResetStream {
            id,
            error_code,
            final_size,
        });
    }

    /// Its last data queued, or reset.
    fn send_part_ended(&self, id: u64) -> bool {
        self.sealed_send_ranges.contains(id) || self.stopped_send_ranges.contains(id)
    }

    /// Lets the peer open another stream in place of one it opened that is done both ways. A
    /// bidirectional stream stays counted until this side has queued its answer or reset it, so
    /// the stream limit bounds the requests waiting for answers, not only those still arriving.
    /// Called once as each part ends; the later call frees the stream.
    fn retire_peer_stream(&mut self, id: u64) {
        if self.initiated_locally(id) {
            return;
        }
        // A peer's unidirectional stream has no part this side sends.
        let unidirectional = id & 0x02 != 0;
        if !(self.recv_stream_closed(id) && (unidirectional || self.send_part_ended(id))) {
            return;
        }
        let max = if unidirectional {
            &mut self.local_max_streams_uni
        } else {
            &mut self.local_max_streams_bidi
        };
        *max = max.saturating_add(1).min(MAX_FLOW_CONTROL);
        let max = *max;
        self.queue_superseding(Frame::MaxStreams {
            uni: unidirectional,
            max,
        });
    }

    /// Whether STOP_SENDING or MAX_STREAM_DATA, which refer to this side's sending part, may arrive
    /// for this stream. Under RFC 9000 those frames can also open a peer's bidirectional stream, so
    /// for a peer stream with no data yet only the stream limit is checked.
    ///
    /// StreamState for a stream this side only receives on, or one of this side's streams not yet
    /// opened; StreamLimit for a peer stream above the limit.
    fn check_send_stream_frame(&self, id: u64) -> Result<(), QuicError> {
        if self.initiated_locally(id) {
            if self.opened_send_ranges.contains(id) {
                return Ok(());
            }
            return Err(QuicError::StreamState);
        }
        if id & 0x02 != 0 {
            return Err(QuicError::StreamState);
        }
        self.check_peer_stream_limit(id)
    }

    /// A raised limit gives a stream waiting on it its turn again.
    pub(super) fn on_max_stream_data(&mut self, id: u64, max: u64) -> Result<(), QuicError> {
        self.check_send_stream_frame(id)?;
        if self.closed_send_ranges.contains(id)
            || self.stopped_send_ranges.contains(id)
            || max <= self.stream_send_limit(id)
        {
            return Ok(());
        }
        if !self.peer_stream_max.contains_key(&id) && self.peer_stream_max.len() >= MAX_STREAMS_HARD
        {
            return Err(QuicError::StreamLimit);
        }
        self.peer_stream_max.insert(id, max);
        self.pending_stream_sends.credit_raised(id);
        Ok(())
    }

    /// Data beyond the flow control window is a connection error; accepting it would make the
    /// advertised window meaningless.
    pub(super) fn on_stream(
        &mut self,
        id: u64,
        offset: u64,
        fin: bool,
        data: Vec<u8>,
    ) -> Result<(), QuicError> {
        if self.recv_stream_closed(id) {
            return Ok(());
        }
        let (_initiated_by_peer, _unidirectional, stream_limit) =
            self.recv_stream_properties(id)?;
        let end = offset
            .checked_add(u64::try_from(data.len()).map_err(|_| QuicError::FlowControl)?)
            .ok_or(QuicError::FlowControl)?;
        if end > stream_limit {
            return Err(QuicError::FlowControl);
        }
        if !self.streams.contains_key(&id) && self.streams.len() >= MAX_STREAMS_HARD {
            return Err(QuicError::StreamLimit);
        }

        let whole = self.whole_streams;
        let sr = self.streams.entry(id).or_default();
        let moves_final_size = sr.fin_offset.is_some_and(|f| end > f || (fin && end != f));
        if moves_final_size || (fin && end < sr.highest_offset) {
            return Err(QuicError::FinalSize);
        }
        if end > sr.highest_offset {
            let delta = end - sr.highest_offset;
            let next_total = self
                .recv_total_highest
                .checked_add(delta)
                .ok_or(QuicError::FlowControl)?;
            let next_buffered = self
                .recv_buffered
                .checked_add(delta)
                .ok_or(QuicError::FlowControl)?;
            if next_total > self.local_max_data || next_buffered > MAX_CONNECTION_REASSEMBLY {
                return Err(QuicError::FlowControl);
            }
            self.recv_total_highest = next_total;
            self.recv_buffered = next_buffered;
            sr.highest_offset = end;
        }
        let held = sr.held();
        let mut newly = sr.asm.push(offset, data, stream_limit)?;
        if fin {
            sr.fin_offset = Some(end);
        }
        if whole {
            if sr.buf.is_empty() {
                sr.buf = std::mem::take(&mut newly);
            } else {
                sr.buf.extend_from_slice(&newly);
            }
        }
        let ended = !sr.done && sr.fin_offset == Some(sr.asm.recv_offset);
        sr.done |= ended;
        self.recv_payload = self.recv_payload - held + sr.held();

        self.ensure_recv_stream_credit(id, stream_limit);
        if whole {
            if ended {
                self.completed_streams.push(id);
            }
        } else if !newly.is_empty() || ended {
            self.recv_payload += newly.capacity();
            self.readable.push((id, newly, ended));
        }
        Ok(())
    }

    /// The DoQ messages whose streams have ended, without their length prefix. A stream whose
    /// length prefix does not match what it carried closes the connection with DOQ_PROTOCOL_ERROR,
    /// as RFC 9250 asks; it would otherwise hold its place under the stream limit unanswered.
    pub fn take_stream_requests(&mut self) -> Vec<(u64, Vec<u8>)> {
        let ended = std::mem::take(&mut self.completed_streams);
        let mut out = Vec::with_capacity(ended.len());
        for id in ended {
            // A stream reset after it ended has nothing left.
            let Some(mut message) = self.release_recv_stream(id) else {
                continue;
            };
            let framed = message
                .get(..2)
                .map(|len| u16::from_be_bytes([len[0], len[1]]) as usize);
            if framed.is_none_or(|len| len == 0 || message.len() != 2 + len) {
                self.close(
                    crate::doq::PROTOCOL_ERROR,
                    "DoQ message length does not match",
                );
                return Vec::new();
            }
            message.drain(..2);
            out.push((id, message));
        }
        out
    }

    pub fn send_dns_message(&mut self, id: u64, dns: &[u8]) -> Result<(), QuicError> {
        self.send_dns_message_owned(id, dns.to_vec())
    }

    pub fn send_dns_message_owned(&mut self, id: u64, mut dns: Vec<u8>) -> Result<(), QuicError> {
        if dns.is_empty() || dns.len() > u16::MAX as usize {
            return Err(QuicError::Frame);
        }
        let length = dns.len();
        dns.reserve_exact(2);
        dns.resize(length + 2, 0);
        dns.copy_within(..length, 2);
        dns[..2].copy_from_slice(&(length as u16).to_be_bytes());
        self.send_stream_owned(id, dns, true)
    }

    pub fn send_dns_messages(&mut self, id: u64, msgs: &[Vec<u8>]) -> Result<(), QuicError> {
        if msgs.len() != 1 {
            return Err(QuicError::Frame);
        }
        self.send_dns_message(id, &msgs[0])
    }

    /// The peer then resets its sending part with RESET_STREAM. Data it sent before that still
    /// arrives, and the caller drops it. Not sent for a stream already fully received or reset, nor
    /// for one of ours past the peer's stream limit: the peer would take that as a limit violation.
    pub fn stop_sending(&mut self, id: u64, error_code: u64) {
        if self.closed || self.recv_stream_closed(id) || !self.peer_allows_stream(id) {
            return;
        }
        self.queue_app_frame(Frame::StopSending { id, error_code });
    }

    /// What the send limit counts: everything the send side holds until acknowledged, and the
    /// frames pending data will still become.
    fn send_buffered_bytes(&self) -> usize {
        self.spaces.iter().fold(
            self.pending_stream_sends.charged_bytes(self.frame_copies())
                + self.send_offsets.len() * OFFSET_ENTRY
                + self.out_frames_app.charged_bytes()
                + self.out_limits.charged_bytes()
                + self.out_frames_early.charged_bytes()
                + self.early_backup.charged_bytes(),
            |total, space| total + space.rtx.charged_bytes() + space.sent.charged_bytes(),
        )
    }

    pub fn take_readable(&mut self) -> Vec<(u64, Vec<u8>, bool)> {
        let mut events = std::mem::take(&mut self.readable);
        self.recv_payload -= events
            .iter()
            .map(|(_, data, _)| data.capacity())
            .sum::<usize>();
        // A stream reset since has no state left, and what it sent before is not handed on.
        events.retain(|(id, _, _)| self.streams.contains_key(id));
        let finished: std::collections::HashSet<u64> = events
            .iter()
            .filter_map(|(id, _, fin)| fin.then_some(*id))
            .collect();
        let mut consumed_by_stream: HashMap<u64, u64> = HashMap::new();
        for (id, data, _) in &events {
            let consumed = data.len() as u64;
            consumed_by_stream
                .entry(*id)
                .and_modify(|total| *total = total.saturating_add(consumed))
                .or_insert(consumed);
        }
        for (id, consumed) in consumed_by_stream {
            if let Some(stream) = self.streams.get_mut(&id) {
                stream.app_consumed = stream
                    .app_consumed
                    .saturating_add(consumed)
                    .min(stream.highest_offset);
            }
            self.recv_buffered = self.recv_buffered.saturating_sub(consumed);
            self.replenish_connection_credit(consumed);
            if !finished.contains(&id) {
                self.extend_recv_stream_credit(id, consumed);
            }
        }
        for id in &finished {
            self.release_recv_stream(*id);
        }
        events
    }

    pub fn take_resets(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.reset_streams)
    }

    /// Ends the stream's receive part and returns the data it kept whole. What the caller has not
    /// taken counts as read, so it goes back to the peer as connection credit.
    fn release_recv_stream(&mut self, id: u64) -> Option<Vec<u8>> {
        let stream = self.remove_recv_stream(id)?;
        let remaining = stream.highest_offset.saturating_sub(stream.app_consumed);
        self.recv_buffered = self.recv_buffered.saturating_sub(remaining);
        self.local_stream_max.remove(&id);
        self.mark_recv_stream_closed(id);
        self.replenish_connection_credit(remaining);
        self.retire_peer_stream(id);
        Some(stream.buf)
    }

    fn remove_recv_stream(&mut self, id: u64) -> Option<StreamRecv> {
        let stream = self.streams.remove(&id)?;
        self.recv_payload -= stream.held();
        Some(stream)
    }

    /// Sent only once enough has accumulated; updating on every read would send too many frames.
    fn replenish_connection_credit(&mut self, consumed: u64) {
        if consumed == 0 {
            return;
        }
        self.local_max_data = self
            .local_max_data
            .saturating_add(consumed)
            .min(MAX_FLOW_CONTROL);
        self.queue_superseding(Frame::MaxData(self.local_max_data));
    }

    fn extend_recv_stream_credit(&mut self, id: u64, consumed: u64) {
        if consumed == 0 || self.recv_stream_closed(id) {
            return;
        }
        let Some(current) = self.local_stream_max.get_mut(&id) else {
            return;
        };
        let next = current.saturating_add(consumed).min(MAX_FLOW_CONTROL);
        if next > *current {
            *current = next;
            self.queue_superseding(Frame::MaxStreamData { id, max: next });
        }
    }

    fn initiated_locally(&self, id: u64) -> bool {
        (id & 0x01 == 1) == (self.role == Role::Server)
    }

    /// Frame for an ID out of range or a peer's unidirectional stream; StreamLimit for a peer
    /// stream that was never opened.
    fn check_send_stream(&self, id: u64) -> Result<(), QuicError> {
        if id >= 1 << 62 {
            return Err(QuicError::Frame);
        }
        if self.initiated_locally(id) {
            return Ok(());
        }
        if id & 0x02 != 0 {
            return Err(QuicError::Frame);
        }
        if !self.streams.contains_key(&id) && !self.recv_stream_closed(id) {
            return Err(QuicError::StreamLimit);
        }
        Ok(())
    }

    /// The peer's flow control limit on this side's sending part of the stream.
    fn stream_send_limit(&self, id: u64) -> u64 {
        let initial = self
            .peer_tp
            .as_ref()
            .or(self.early_peer_tp.as_ref())
            .map_or(0, |tp| {
                if id & 0x02 != 0 {
                    tp.initial_max_stream_data_uni
                } else if self.initiated_locally(id) {
                    tp.initial_max_stream_data_bidi_remote
                } else {
                    tp.initial_max_stream_data_bidi_local
                }
            });
        self.peer_stream_max
            .get(&id)
            .map_or(initial, |&max| max.max(initial))
    }

    /// Whether the peer's stream limit covers the stream.
    fn peer_allows_stream(&self, id: u64) -> bool {
        let allowed = if id & 0x02 != 0 {
            self.peer_max_streams_uni
        } else {
            self.peer_max_streams_bidi
        };
        !self.initiated_locally(id) || id >> 2 < allowed
    }

    /// Frames each pending byte becomes: a 0-RTT frame also keeps a copy to resend in 1-RTT.
    fn frame_copies(&self) -> usize {
        if self.can_send_early() {
            2
        } else {
            1
        }
    }

    /// Cuts STREAM frames from pending data into the room left in the packet, streams taking
    /// turns. A stream short of credit waits out of turn until the peer raises its limit; without
    /// connection credit, nothing more is cut.
    pub(super) fn append_stream_frames(
        &mut self,
        payload: &mut Vec<u8>,
        retransmittable: &mut Vec<Frame>,
        ack_eliciting: &mut bool,
        max_payload: usize,
    ) {
        while let Some(id) = self.pending_stream_sends.first_turn() {
            if !self.peer_allows_stream(id) {
                self.pending_stream_sends.wait_for_streams(id);
                continue;
            }
            let Some(pending) = self.pending_stream_sends.get(id) else {
                return;
            };
            let offset = pending.next_offset();
            let remaining = pending.remaining();
            let header = 1 + varint::len(id) + if offset == 0 { 0 } else { varint::len(offset) };
            let room = max_payload.saturating_sub(payload.len() + header);
            let len = if remaining == 0 {
                0
            } else {
                let stream_credit = self.stream_send_limit(id).saturating_sub(offset);
                if stream_credit == 0 {
                    self.pending_stream_sends.wait_for_credit(id);
                    continue;
                }
                let credit = stream_credit.min(self.peer_max_data.saturating_sub(self.send_total));
                let fits = room.saturating_sub(varint::len(room as u64));
                remaining
                    .min(fits)
                    .min(usize::try_from(credit).unwrap_or(usize::MAX))
            };
            if room == 0 || (remaining > 0 && len == 0) {
                return;
            }
            let Some(frame) = self.pending_stream_sends.take(id, len) else {
                return;
            };
            self.send_total += len as u64;
            if let Frame::Stream { fin: true, .. } = frame {
                self.send_offsets.remove(&id);
                self.peer_stream_max.remove(&id);
                self.closed_send_ranges.insert(id);
            }
            frame::encode(payload, &frame);
            *ack_eliciting = true;
            if self.can_send_early() {
                self.early_backup.push(frame.clone());
            }
            retransmittable.push(frame);
        }
    }

    /// Queued when the window is short.
    pub fn send_stream(&mut self, id: u64, data: &[u8], fin: bool) -> Result<(), QuicError> {
        self.send_stream_owned(id, data.to_vec(), fin)
    }

    /// Takes the buffer as is; a frame carrying all of it carries the buffer itself.
    pub fn send_stream_owned(
        &mut self,
        id: u64,
        data: Vec<u8>,
        fin: bool,
    ) -> Result<(), QuicError> {
        if self.closed {
            return Err(QuicError::Closed);
        }
        if data.len() > MAX_STREAM_REASSEMBLY as usize {
            return Err(QuicError::FlowControl);
        }
        if self.stopped_send_ranges.contains(id)
            || self.closed_send_ranges.contains(id)
            || self.sealed_send_ranges.contains(id)
        {
            return Err(QuicError::StreamClosed);
        }
        self.check_send_stream(id)?;
        if data.is_empty() && !fin {
            return Ok(());
        }
        let offset = self.send_offsets.get(&id).copied().unwrap_or(0);
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(QuicError::FlowControl)?;
        let charge =
            PendingSends::charge(data.len(), data.capacity(), self.frame_copies()) + OFFSET_ENTRY;
        if self.send_buffered_bytes() + charge > MAX_CONNECTION_SEND_BUFFER {
            return Err(QuicError::FlowControl);
        }
        self.send_offsets.insert(id, end);
        if self.initiated_locally(id) {
            self.opened_send_ranges.insert(id);
        }
        self.pending_stream_sends.add(id, offset, data, fin);
        if fin {
            self.sealed_send_ranges.insert(id);
            self.retire_peer_stream(id);
        }
        Ok(())
    }

    pub fn open_uni_stream(&mut self) -> Result<u64, QuicError> {
        if self.closed {
            return Err(QuicError::Closed);
        }
        if self.next_uni >= (1u64 << 60) {
            return Err(QuicError::StreamLimit);
        }
        let suffix = if self.role == Role::Client {
            0x02
        } else {
            0x03
        };
        let id = (self.next_uni << 2) | suffix;
        self.next_uni += 1;
        Ok(id)
    }
}

#[cfg(test)]
mod tests;
