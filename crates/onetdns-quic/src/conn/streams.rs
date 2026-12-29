//! Streams: receiving and reassembling data, flow control credit, and queueing data to send.

use onetdns_core::memory::{extend_within, queue_room, CountedMap};

use super::error::QuicError;
use super::limits::{MAX_FLOW_CONTROL, MAX_STREAM_REASSEMBLY};
use super::reassembly::Reasm;
use super::sending::SendStream;
use super::{Connection, Role, APP};
use crate::doq::message_end;
use crate::frame::{self, Frame};
use crate::params::MAX_STREAMS_LIMIT;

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
    /// Hands stream data to [`Connection::next_readable`] as it arrives, instead of each stream
    /// whole to [`Connection::next_stream_request`] once it ends. HTTP/3 reads this way, since its
    /// control streams never end. Called before the first datagram.
    pub fn read_streams_as_they_arrive(&mut self) {
        self.whole_streams = false;
    }

    /// Returns the initial window.
    ///
    /// StreamLimit when the peer opened more streams than allowed; StreamState for a send-only
    /// stream of this side or one of this side's streams not yet opened.
    pub(super) fn recv_stream_properties(
        &mut self,
        id: u64,
    ) -> Result<(bool, bool, u64), QuicError> {
        let initiated_by_peer = !self.initiated_locally(id);
        let unidirectional = id & 0x02 != 0;

        if initiated_by_peer {
            self.open_peer_stream(id)?;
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

    /// Opens the peer's stream `id` and, as RFC 9000 has it, every stream of its kind below it.
    /// StreamLimit above the limit this side has sent.
    fn open_peer_stream(&mut self, id: u64) -> Result<(), QuicError> {
        let unidirectional = id & 0x02 != 0;
        let advertised = if unidirectional {
            self.sent_max_streams_uni
        } else {
            self.sent_max_streams_bidi
        };
        if id >> 2 >= advertised {
            return Err(QuicError::StreamLimit);
        }
        if !unidirectional {
            self.peer_opened_bidi = self.peer_opened_bidi.max((id >> 2) + 1);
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
        self.data_taken();
        let request = !self.initiated_locally(id) && id & 0x02 == 0;
        if request && !self.send_part_ended(id) {
            self.abort_send(id, error_code);
        }
        self.retire_peer_stream(id);
        self.reset_streams.push_back((id, error_code));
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

    /// The stream's data goes now; ranges already sent are dropped when next resent, so a packet
    /// full of STOP_SENDING frames walks none of them. RFC 9000 makes the final size the bytes
    /// sent, which the peer counts against flow control, not the bytes queued.
    fn abort_send(&mut self, id: u64, error_code: u64) {
        let final_size = self.send_streams.stop(id);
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

    /// Counts a stream the peer opened as done once both its parts have ended. A bidirectional
    /// stream stays open until this side has queued its answer or reset it, so a request waiting
    /// for its answer still counts. A unidirectional one has no part this side sends, and the peer
    /// may open another in its place. Called once as each part ends; the later call retires it.
    fn retire_peer_stream(&mut self, id: u64) {
        if self.initiated_locally(id) {
            return;
        }
        let unidirectional = id & 0x02 != 0;
        if !(self.recv_stream_closed(id) && (unidirectional || self.send_part_ended(id))) {
            return;
        }
        if !unidirectional {
            self.peer_retired_bidi += 1;
            return;
        }
        self.local_max_streams_uni = (self.local_max_streams_uni + 1).min(MAX_STREAMS_LIMIT);
        let max = self.local_max_streams_uni;
        self.queue_superseding(Frame::MaxStreams { uni: true, max });
    }

    /// What a stream the peer opens makes the connection keep at the least, as
    /// [`Connection::retained_payload_bytes`] counts it: its receive state and flow control limit
    /// while the request comes in, and its sending part while the answer goes out.
    pub const PEER_STREAM_BYTES: usize = CountedMap::<u64, StreamRecv>::LEAST_ENTRY_BYTES
        + CountedMap::<u64, u64>::LEAST_ENTRY_BYTES
        + CountedMap::<u64, SendStream>::LEAST_ENTRY_BYTES;

    /// Lets the peer have `open` bidirectional streams that are not done at once. The limit never
    /// goes down, and is raised once the peer has used half of what it may have, so a raise rarely
    /// needs a packet of its own.
    pub fn allow_peer_streams(&mut self, open: u64) {
        if self.closed {
            return;
        }
        let opened = self.peer_opened_bidi;
        let max = self
            .peer_retired_bidi
            .saturating_add(open)
            .min(MAX_STREAMS_LIMIT);
        let unused = self.local_max_streams_bidi.saturating_sub(opened);
        if max > self.local_max_streams_bidi && unused <= (max - opened) / 2 {
            self.local_max_streams_bidi = max;
            self.queue_superseding(Frame::MaxStreams { uni: false, max });
        }
    }

    /// Lets the peer have `window` bytes of stream data that the caller has not taken. Like
    /// [`Connection::allow_peer_streams`], the limit never goes down and is raised once the peer
    /// has used half of what it may send. A server's limit rises only by this call; a client's also
    /// rises as its caller takes data, keeping its first window.
    pub fn allow_peer_data(&mut self, window: u64) {
        if self.closed {
            return;
        }
        let received = self.recv_total_highest;
        let taken = received.saturating_sub(self.recv_buffered);
        let max = taken.saturating_add(window).min(MAX_FLOW_CONTROL);
        let unused = self.local_max_data.saturating_sub(received);
        if max > self.local_max_data && unused <= (max - received) / 2 {
            self.local_max_data = max;
            self.queue_superseding(Frame::MaxData(max));
        }
    }

    /// Stream data received that the caller has not taken. A stream taken whole keeps all its data
    /// here until it ends.
    pub fn untaken_stream_bytes(&self) -> u64 {
        self.recv_buffered
    }

    /// A server's caller holds what it takes until it answers, so only the caller knows when
    /// that room is free again.
    fn data_taken(&mut self) {
        if self.role == Role::Client {
            self.allow_peer_data(self.base_tp.initial_max_data);
        }
    }

    /// Whether STOP_SENDING or MAX_STREAM_DATA, which refer to this side's sending part, may arrive
    /// for this stream. Under RFC 9000 those frames can also open a peer's bidirectional stream, so
    /// for a peer stream with no data yet only the stream limit is checked.
    ///
    /// StreamState for a stream this side only receives on, or one of this side's streams not yet
    /// opened; StreamLimit for a peer stream above the limit.
    fn check_send_stream_frame(&mut self, id: u64) -> Result<(), QuicError> {
        if self.initiated_locally(id) {
            if self.opened_send_ranges.contains(id) {
                return Ok(());
            }
            return Err(QuicError::StreamState);
        }
        if id & 0x02 != 0 {
            return Err(QuicError::StreamState);
        }
        self.open_peer_stream(id)
    }

    /// A raised limit gives a stream waiting on it its turn again.
    pub(super) fn on_max_stream_data(&mut self, id: u64, max: u64) -> Result<(), QuicError> {
        self.check_send_stream_frame(id)?;
        if self.closed_send_ranges.contains(id)
            || self.stopped_send_ranges.contains(id)
            || max <= self.stream_send_limit(id, self.send_streams.peer_max(id))
        {
            return Ok(());
        }
        self.send_streams.raise_limit(id, max);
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
            if next_total > self.local_max_data {
                return Err(QuicError::FlowControl);
            }
            self.recv_total_highest = next_total;
            self.recv_buffered += delta;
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
                // Data joined from pieces that came out of order can have room to spare.
                sr.buf.shrink_to(message_end(&sr.buf).unwrap_or(usize::MAX));
            } else {
                let end = message_end(&sr.buf).unwrap_or(usize::MAX);
                extend_within(&mut sr.buf, &newly, end);
            }
        }
        let ended = !sr.done && sr.fin_offset == Some(sr.asm.recv_offset);
        sr.done |= ended;
        self.recv_payload = self.recv_payload - held + sr.held();

        self.ensure_recv_stream_credit(id, stream_limit);
        if whole {
            if ended {
                self.completed_streams.push_back(id);
            }
        } else if !newly.is_empty() || ended {
            self.recv_payload += newly.capacity();
            self.readable.push_back((id, newly, ended));
        }
        Ok(())
    }

    /// The DoQ message of the next stream that ended, without its length prefix. A stream whose
    /// length prefix does not match what it carried closes the connection with DOQ_PROTOCOL_ERROR,
    /// as RFC 9250 asks; it would otherwise hold its place under the stream limit unanswered.
    pub fn next_stream_request(&mut self) -> Option<(u64, Vec<u8>)> {
        let next = self.next_ended_message();
        if let Some(room) = queue_room(
            self.completed_streams.len(),
            self.completed_streams.capacity(),
        ) {
            self.completed_streams.shrink_to(room);
        }
        self.data_taken();
        next
    }

    fn next_ended_message(&mut self) -> Option<(u64, Vec<u8>)> {
        while let Some(id) = self.completed_streams.pop_front() {
            // A stream reset after it ended has nothing left.
            let Some(mut message) = self.release_recv_stream(id) else {
                continue;
            };
            if message.len() == 2 || message_end(&message) != Some(message.len()) {
                self.completed_streams.clear();
                self.close(
                    crate::doq::PROTOCOL_ERROR,
                    "DoQ message length does not match",
                );
                return None;
            }
            message.drain(..2);
            return Some((id, message));
        }
        None
    }

    /// Every DoQ message [`Connection::next_stream_request`] would give.
    #[cfg(test)]
    pub(crate) fn take_stream_requests(&mut self) -> Vec<(u64, Vec<u8>)> {
        std::iter::from_fn(|| self.next_stream_request()).collect()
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

    /// Gives up on the request on stream `id`: the peer is asked to stop answering, and what of
    /// the request is not yet sent never goes out, its sending part reset instead. A stream past
    /// the peer's stream limit is reset and stopped once the limit covers it.
    pub fn abandon(&mut self, id: u64, error_code: u64) {
        let unsent = self
            .send_streams
            .get(id)
            .is_some_and(SendStream::has_unsent);
        if self.closed || !unsent {
            self.stop_sending(id, error_code);
        } else if self.peer_allows_stream(id) {
            self.abort_send(id, error_code);
            self.stop_sending(id, error_code);
        } else {
            self.send_streams.abandon(id, error_code);
        }
    }

    /// Resets and stops the streams given up past the peer's stream limits that the limits now
    /// cover.
    pub(super) fn end_abandoned(&mut self) {
        for (uni, max) in [
            (false, self.peer_max_streams_bidi),
            (true, self.peer_max_streams_uni),
        ] {
            while let Some((id, error_code)) = self.send_streams.take_abandoned(uni, max) {
                self.abort_send(id, error_code);
                self.stop_sending(id, error_code);
            }
        }
    }

    /// The next piece of data a stream read as it arrives received, and whether it ended the
    /// stream.
    pub fn next_readable(&mut self) -> Option<(u64, Vec<u8>, bool)> {
        let next = self.next_readable_piece();
        if let Some(room) = queue_room(self.readable.len(), self.readable.capacity()) {
            self.readable.shrink_to(room);
        }
        self.data_taken();
        next
    }

    fn next_readable_piece(&mut self) -> Option<(u64, Vec<u8>, bool)> {
        while let Some((id, data, fin)) = self.readable.pop_front() {
            self.recv_payload -= data.capacity();
            // A stream reset since has no state left, and what it sent before is not handed on.
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            let consumed = data.len() as u64;
            stream.app_consumed = stream
                .app_consumed
                .saturating_add(consumed)
                .min(stream.highest_offset);
            // Once its final size is known, the peer needs no more credit for the stream.
            let size_known = stream.fin_offset.is_some();
            self.recv_buffered = self.recv_buffered.saturating_sub(consumed);
            if fin {
                self.release_recv_stream(id);
            } else if !size_known {
                self.extend_recv_stream_credit(id, consumed);
            }
            return Some((id, data, fin));
        }
        None
    }

    /// Every piece [`Connection::next_readable`] would give.
    #[cfg(test)]
    pub(crate) fn take_readable(&mut self) -> Vec<(u64, Vec<u8>, bool)> {
        std::iter::from_fn(|| self.next_readable()).collect()
    }

    /// The next stream the peer reset, as (stream, error code).
    pub fn next_reset(&mut self) -> Option<(u64, u64)> {
        let reset = self.reset_streams.pop_front();
        if let Some(room) = queue_room(self.reset_streams.len(), self.reset_streams.capacity()) {
            self.reset_streams.shrink_to(room);
        }
        reset
    }

    /// Every reset [`Connection::next_reset`] would give.
    #[cfg(test)]
    pub(crate) fn take_resets(&mut self) -> Vec<(u64, u64)> {
        std::iter::from_fn(|| self.next_reset()).collect()
    }

    /// Ends the stream's receive part and returns the data it kept whole, which no longer counts as
    /// buffered.
    fn release_recv_stream(&mut self, id: u64) -> Option<Vec<u8>> {
        let stream = self.remove_recv_stream(id)?;
        let remaining = stream.highest_offset.saturating_sub(stream.app_consumed);
        self.recv_buffered = self.recv_buffered.saturating_sub(remaining);
        self.local_stream_max.remove(&id);
        self.mark_recv_stream_closed(id);
        self.retire_peer_stream(id);
        Some(stream.buf)
    }

    fn remove_recv_stream(&mut self, id: u64) -> Option<StreamRecv> {
        let stream = self.streams.remove(&id)?;
        self.recv_payload -= stream.held();
        Some(stream)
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

    /// The peer's flow control limit on this side's sending part of the stream, which its
    /// MAX_STREAM_DATA frames raised to `raised`.
    fn stream_send_limit(&self, id: u64, raised: u64) -> u64 {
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
        raised.max(initial)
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

    /// Cuts STREAM frames from queued data into the room left in the packet, each stream's data
    /// whole before the next's. A stream short of credit waits out of turn until the peer raises
    /// its limit; without connection credit, nothing more is cut. The frames are kept with the
    /// application space's packet being built.
    pub(super) fn append_stream_frames(
        &mut self,
        payload: &mut Vec<u8>,
        ack_eliciting: &mut bool,
        max_payload: usize,
    ) {
        let early = self.can_send_early();
        while let Some(next) = self.send_streams.first_turn() {
            let id = next.id;
            if !self.peer_allows_stream(id) {
                self.send_streams.wait_for_streams(id);
                continue;
            }
            let room = max_payload.saturating_sub(payload.len());
            let fits = frame::data_fits(frame::stream_fields(id, next.offset), room);
            let len = if next.remaining == 0 {
                0
            } else {
                let stream_credit = self
                    .stream_send_limit(id, next.peer_max)
                    .saturating_sub(next.offset);
                if stream_credit == 0 {
                    self.send_streams.wait_for_credit(id);
                    continue;
                }
                let credit = stream_credit.min(self.peer_max_data.saturating_sub(self.send_total));
                next.remaining
                    .min(fits.unwrap_or(0))
                    .min(usize::try_from(credit).unwrap_or(usize::MAX))
            };
            if fits.is_none() || (next.remaining > 0 && len == 0) {
                return;
            }
            let Some(range) = self.send_streams.send(id, len, payload) else {
                return;
            };
            self.send_total += len as u64;
            if range.fin {
                self.closed_send_ranges.insert(id);
            }
            *ack_eliciting = true;
            if early {
                self.early_backup.push(range);
            }
            self.spaces[APP].sent.keep(range.into());
        }
    }

    /// Queued when the window is short.
    pub fn send_stream(&mut self, id: u64, data: &[u8], fin: bool) -> Result<(), QuicError> {
        self.send_stream_owned(id, data.to_vec(), fin)
    }

    /// Takes the buffer as is; a stream with nothing queued keeps it without a copy.
    pub fn send_stream_owned(
        &mut self,
        id: u64,
        data: Vec<u8>,
        fin: bool,
    ) -> Result<(), QuicError> {
        if self.closed {
            return Err(QuicError::Closed);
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
        if self.initiated_locally(id) {
            self.opened_send_ranges.insert(id);
        }
        self.send_streams.add(id, data, fin);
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
