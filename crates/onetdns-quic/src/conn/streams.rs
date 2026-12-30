//! Streams: receiving and reassembling data, flow control credit, and queueing data to send.

use onetdns_core::memory::{extend_within, queue_room, CountedMap};

use super::error::QuicError;
use super::reassembly::Reasm;
use super::sending::SendStream;
use super::{Connection, Role};
use crate::doq::message_end;
use crate::frame::{self, Frame};
use crate::params::MAX_STREAMS_LIMIT;
use crate::varint;

#[derive(Default)]
pub(super) struct StreamRecv {
    asm: Reasm,
    /// The data so far, while the stream is taken whole.
    buf: Vec<u8>,
    fin_offset: Option<u64>,
    /// Counted for flow control.
    highest_offset: u64,
}

impl StreamRecv {
    /// The data it holds, by capacity.
    fn held(&self) -> usize {
        self.asm.retained_payload_bytes() + self.buf.capacity()
    }

    /// All its data has arrived.
    fn is_whole(&self) -> bool {
        self.fin_offset == Some(self.asm.recv_offset)
    }
}

/// The peer's flow control window, which RFC 9000 has every stream draw on up to its highest
/// offset.
pub(super) struct RecvWindow {
    /// The most the peer may send; only grows.
    limit: u64,
    received: u64,
    /// Received, but not yet taken by the caller.
    untaken: u64,
}

impl RecvWindow {
    pub(super) fn new(limit: u64) -> Self {
        Self {
            limit,
            received: 0,
            untaken: 0,
        }
    }

    /// FlowControl past the limit; accepting it would make the advertised window meaningless.
    fn receive(&mut self, bytes: u64) -> Result<(), QuicError> {
        if bytes > self.limit - self.received {
            return Err(QuicError::FlowControl);
        }
        self.received += bytes;
        self.untaken += bytes;
        Ok(())
    }

    /// The limit that lets the peer have `window` bytes untaken, once it has used half of what
    /// it may send.
    fn raise(&mut self, window: u64) -> Option<u64> {
        let taken = self.received - self.untaken;
        let limit = taken.saturating_add(window).min(varint::MAX);
        let unused = self.limit - self.received;
        if limit <= self.limit || unused > (limit - self.received) / 2 {
            return None;
        }
        self.limit = limit;
        Some(limit)
    }
}

impl Connection {
    /// Hands stream data to [`Connection::next_readable`] as it arrives, instead of each stream
    /// whole to [`Connection::next_stream_request`] once it ends. HTTP/3 reads this way, since its
    /// control streams never end. Called before the first datagram.
    pub fn read_streams_as_they_arrive(&mut self) {
        self.whole_streams = false;
    }

    /// StreamLimit when the peer opened more streams than allowed; StreamState for a send-only
    /// stream of this side or one of this side's streams not yet opened.
    pub(super) fn check_recv_stream(&mut self, id: u64) -> Result<(), QuicError> {
        if !self.initiated_locally(id) {
            return self.open_peer_stream(id);
        }
        if id & 0x02 != 0 || !self.opened_locally(id) {
            return Err(QuicError::StreamState);
        }
        Ok(())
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

    /// Whether all of the peer's sending part of the stream has come or was reset.
    fn recv_stream_ended(&self, id: u64) -> bool {
        self.ended_recv.contains(id)
    }

    fn end_recv(&mut self, id: u64) {
        self.ended_recv.insert(id);
        self.retire_peer_stream(id);
    }

    /// Drops buffered data and settles flow control. Neither DoQ nor DoH3 hands on a request
    /// before its stream ends, so a request reset before then gets no answer, and this side resets
    /// its own sending part with the peer's code. What of the stream waits in `arrived` is skipped
    /// when its turn comes, since the stream's state is gone. A stream whose data has all come is
    /// read as if it were not reset, as RFC 9000 allows.
    pub(super) fn on_reset_stream(
        &mut self,
        id: u64,
        error_code: u64,
        final_size: u64,
    ) -> Result<(), QuicError> {
        if self.recv_stream_ended(id) {
            return Ok(());
        }
        self.check_recv_stream(id)?;
        let mut received = 0;
        let mut handed_on = 0;
        if let Some(stream) = self.streams.get(&id) {
            if stream.fin_offset.is_some_and(|fin| fin != final_size)
                || final_size < stream.highest_offset
            {
                return Err(QuicError::FinalSize);
            }
            if stream.is_whole() {
                return Ok(());
            }
            received = stream.highest_offset;
            handed_on = stream.asm.recv_offset - stream.buf.len() as u64;
        }
        self.recv_window.receive(final_size - received)?;
        self.recv_window.untaken -= final_size - handed_on;
        self.remove_recv_stream(id);
        self.data_taken();
        let request = !self.initiated_locally(id) && id & 0x02 == 0;
        if request && !self.send_part_ended(id) {
            self.abort_send(id, error_code);
        }
        self.end_recv(id);
        self.reset_streams.push_back((id, error_code));
        Ok(())
    }

    /// Answers with RESET_STREAM, even for a peer stream that has carried no data yet.
    pub(super) fn on_stop_sending(&mut self, id: u64, error_code: u64) -> Result<(), QuicError> {
        self.check_send_stream_frame(id)?;
        if self.has_sent_all(id) {
            return Ok(());
        }
        let ended = self.send_part_ended(id);
        self.abort_send(id, error_code);
        if !ended {
            self.retire_peer_stream(id);
        }
        Ok(())
    }

    /// Ends this side's sending part of stream `id` with RESET_STREAM, for an answer that will
    /// never come. StreamClosed when that part has already ended.
    pub fn reset_stream(&mut self, id: u64, error_code: u64) -> Result<(), QuicError> {
        if self.is_closed() {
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
        self.open_locally(id);
        self.abort_send(id, error_code);
        self.retire_peer_stream(id);
        Ok(())
    }

    /// The stream's data goes now; ranges already sent are dropped when next resent, so a packet
    /// full of STOP_SENDING frames walks none of them. RFC 9000 makes the final size the bytes
    /// sent, which the peer counts against flow control, not the bytes queued.
    fn abort_send(&mut self, id: u64, error_code: u64) {
        let final_size = self.send_streams.stop(id);
        self.ended_send.insert(id);
        self.out_frames_app.push(Frame::ResetStream {
            id,
            error_code,
            final_size,
        });
    }

    /// Its last data queued, or reset.
    fn send_part_ended(&self, id: u64) -> bool {
        self.ended_send.contains(id)
    }

    /// Whether this side has sent the end of the stream, its FIN or RESET_STREAM.
    fn has_sent_all(&self, id: u64) -> bool {
        let stream = self.send_streams.get(id);
        self.send_part_ended(id) && !stream.is_some_and(SendStream::has_unsent)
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
        if !(self.recv_stream_ended(id) && (unidirectional || self.send_part_ended(id))) {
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
    /// [`Connection::retained_payload_bytes`] counts it: its receive state while the request comes
    /// in, and its sending part while the answer goes out.
    pub const PEER_STREAM_BYTES: usize = CountedMap::<u64, StreamRecv>::LEAST_ENTRY_BYTES
        + CountedMap::<u64, SendStream>::LEAST_ENTRY_BYTES;

    /// The latest bidirectional stream the peer opened whose number, the ID without the two bits
    /// that tell its kind, ends in `low`.
    pub fn recent_stream(&self, low: u32) -> u64 {
        let last = self.peer_opened_bidi.saturating_sub(1);
        let since = (last as u32).wrapping_sub(low);
        last.saturating_sub(u64::from(since)) << 2
    }

    /// The first bidirectional stream the peer has not opened.
    pub(crate) fn first_unopened_stream(&self) -> u64 {
        self.peer_opened_bidi << 2
    }

    /// Lets the peer have `open` bidirectional streams that are not done at once. The limit never
    /// goes down, and is raised once the peer has used half of what it may have, so a raise rarely
    /// needs a packet of its own.
    pub fn allow_peer_streams(&mut self, open: u64) {
        if self.is_closed() {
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
        if self.is_closed() {
            return;
        }
        if let Some(limit) = self.recv_window.raise(window) {
            self.queue_superseding(Frame::MaxData(limit));
        }
    }

    /// Stream data received that the caller has not taken. A stream taken whole keeps all its data
    /// here until it ends.
    pub fn untaken_stream_bytes(&self) -> u64 {
        self.recv_window.untaken
    }

    /// A server's caller holds what it takes until it answers, so only the caller knows when
    /// that room is free again.
    fn data_taken(&mut self) {
        if self.role == Role::Client {
            self.allow_peer_data(self.client_window);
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
            if self.opened_locally(id) {
                return Ok(());
            }
            return Err(QuicError::StreamState);
        }
        if id & 0x02 != 0 {
            return Err(QuicError::StreamState);
        }
        self.open_peer_stream(id)
    }

    /// Raises how many streams of the kind this side may open, and gives those waiting on it their
    /// turn again.
    pub(super) fn on_max_streams(&mut self, uni: bool, max: u64) {
        let allowed = if uni {
            &mut self.peer_max_streams_uni
        } else {
            &mut self.peer_max_streams_bidi
        };
        if max > *allowed {
            *allowed = max;
            self.send_streams.streams_raised(uni, max);
            self.end_abandoned();
        }
    }

    /// A raised limit gives a stream waiting on it its turn again.
    pub(super) fn on_max_stream_data(&mut self, id: u64, max: u64) -> Result<(), QuicError> {
        self.check_send_stream_frame(id)?;
        let limit = self.stream_send_limit(id, self.send_streams.peer_max(id));
        if max <= limit || self.has_sent_all(id) {
            return Ok(());
        }
        self.send_streams.raise_limit(id, max);
        Ok(())
    }

    /// A stream that comes whole in one frame, as most queries do, goes straight to `arrived`.
    pub(super) fn on_stream(
        &mut self,
        id: u64,
        offset: u64,
        fin: bool,
        data: Vec<u8>,
    ) -> Result<(), QuicError> {
        if self.recv_stream_ended(id) {
            return Ok(());
        }
        self.check_recv_stream(id)?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(QuicError::FlowControl)?;
        if fin && offset == 0 && !self.streams.contains_key(&id) {
            self.recv_window.receive(end)?;
            self.end_recv(id);
            self.arrive(id, data, true);
            return Ok(());
        }

        let whole = self.whole_streams;
        let sr = self.streams.entry(id).or_default();
        let past_end = sr.fin_offset.is_some_and(|f| end > f);
        if past_end || (fin && end < sr.highest_offset) {
            return Err(QuicError::FinalSize);
        }
        if end > sr.highest_offset {
            self.recv_window.receive(end - sr.highest_offset)?;
            sr.highest_offset = end;
        }
        let held = sr.held();
        let was_whole = sr.is_whole();
        let mut newly = sr.asm.push(offset, data)?;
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
        let ended = !was_whole && sr.is_whole();
        self.recv_payload = self.recv_payload - held + sr.held();

        if !whole {
            if !newly.is_empty() || ended {
                self.arrive(id, newly, ended);
            }
        } else if ended {
            if let Some(stream) = self.remove_recv_stream(id) {
                self.end_recv(id);
                self.arrive(id, stream.buf, true);
            }
        }
        Ok(())
    }

    fn arrive(&mut self, id: u64, data: Vec<u8>, fin: bool) {
        self.recv_payload += data.capacity();
        self.arrived.push_back((id, data, fin));
    }

    /// The DoQ message of the next stream that ended, without its length prefix. A stream whose
    /// length prefix does not match what it carried closes the connection with DOQ_PROTOCOL_ERROR,
    /// as RFC 9250 asks; it would otherwise hold its place under the stream limit unanswered.
    pub fn next_stream_request(&mut self) -> Option<(u64, Vec<u8>)> {
        let (id, mut message, _) = self.next_readable()?;
        if message.len() == 2 || message_end(&message) != Some(message.len()) {
            while self.next_readable().is_some() {}
            self.close(
                crate::doq::PROTOCOL_ERROR,
                "DoQ message length does not match",
            );
            return None;
        }
        message.drain(..2);
        Some((id, message))
    }

    pub fn send_dns_message(&mut self, id: u64, dns: &[u8]) -> Result<(), QuicError> {
        let message = crate::doq::message(dns).ok_or(QuicError::Frame)?;
        self.send_stream_owned(id, message, true)
    }

    /// The peer then resets its sending part with RESET_STREAM. Data it sent before that still
    /// arrives, and the caller drops it. Not sent for a stream already fully received or reset, nor
    /// for one of ours past the peer's stream limit: the peer would take that as a limit violation.
    pub fn stop_sending(&mut self, id: u64, error_code: u64) {
        if self.is_closed() || self.recv_stream_ended(id) || !self.peer_allows_stream(id) {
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
        if self.is_closed() || !unsent {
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

    /// The next piece of stream data that came, and whether it ended its stream.
    pub fn next_readable(&mut self) -> Option<(u64, Vec<u8>, bool)> {
        let next = self.next_arrived();
        if let Some(room) = queue_room(self.arrived.len(), self.arrived.capacity()) {
            self.arrived.shrink_to(room);
        }
        self.data_taken();
        next
    }

    fn next_arrived(&mut self) -> Option<(u64, Vec<u8>, bool)> {
        while let Some((id, data, fin)) = self.arrived.pop_front() {
            self.recv_payload -= data.capacity();
            self.recv_window.untaken -= data.len() as u64;
            if fin {
                if self.remove_recv_stream(id).is_some() {
                    self.end_recv(id);
                }
            } else if !self.streams.contains_key(&id) {
                // Reset since.
                continue;
            }
            return Some((id, data, fin));
        }
        None
    }

    /// The next stream the peer reset, as (stream, error code).
    pub fn next_reset(&mut self) -> Option<(u64, u64)> {
        let reset = self.reset_streams.pop_front();
        if let Some(room) = queue_room(self.reset_streams.len(), self.reset_streams.capacity()) {
            self.reset_streams.shrink_to(room);
        }
        reset
    }

    fn remove_recv_stream(&mut self, id: u64) -> Option<StreamRecv> {
        let stream = self.streams.remove(&id)?;
        self.recv_payload -= stream.held();
        Some(stream)
    }

    fn initiated_locally(&self, id: u64) -> bool {
        (id & 0x01 == 1) == (self.role == Role::Server)
    }

    /// Whether this side opened the stream, one of its own.
    fn opened_locally(&self, id: u64) -> bool {
        id >> 2 < self.opened[usize::from(id & 0x02 != 0)]
    }

    /// Opens the stream if it is one of this side's.
    fn open_locally(&mut self, id: u64) {
        if self.initiated_locally(id) {
            let opened = &mut self.opened[usize::from(id & 0x02 != 0)];
            *opened = (*opened).max((id >> 2) + 1);
        }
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
        if id >> 2 >= self.peer_opened_bidi {
            return Err(QuicError::StreamLimit);
        }
        Ok(())
    }

    /// The peer's flow control limit on this side's sending part of the stream, which its
    /// MAX_STREAM_DATA frames raised to `raised`.
    fn stream_send_limit(&self, id: u64, raised: u64) -> u64 {
        let ours = self.initiated_locally(id);
        raised.max(self.peer_stream_windows.first(id, ours))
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

    /// Whether a stream has its turn and the connection's flow control lets it send.
    pub(super) fn has_stream_turn(&mut self) -> bool {
        let streams = &mut self.send_streams;
        streams.has_turn()
            && (self.send_total < self.peer_max_data
                || streams.first_turn().is_some_and(|next| next.remaining == 0))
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
            *ack_eliciting = true;
            if let Some(opening) = self.opening.as_mut().filter(|_| early) {
                opening.early_backup.push(range);
            }
            self.spaces.app.sent.keep(range.into());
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
        if self.is_closed() {
            return Err(QuicError::Closed);
        }
        if self.send_part_ended(id) {
            return Err(QuicError::StreamClosed);
        }
        self.check_send_stream(id)?;
        if data.is_empty() && !fin {
            return Ok(());
        }
        self.open_locally(id);
        self.send_streams.add(id, data, fin);
        if fin {
            self.ended_send.insert(id);
            self.retire_peer_stream(id);
        }
        Ok(())
    }

    pub fn open_uni_stream(&mut self) -> Result<u64, QuicError> {
        if self.is_closed() {
            return Err(QuicError::Closed);
        }
        let number = self.opened[1];
        if number >= MAX_STREAMS_LIMIT {
            return Err(QuicError::StreamLimit);
        }
        self.opened[1] += 1;
        Ok(number << 2 | 0x02 | u64::from(self.role == Role::Server))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/streams/mod.rs"]
mod tests;
