use onetdns_core::memory::{extend_within, queue_room, CountedMap};

use super::error::QuicError;
use super::reassembly::Reasm;
use super::sending::SendStream;
use super::{Connection, Role};
use crate::doq::message_end;
use crate::frame::{self, Frame};
use crate::params::MAX_STREAMS_LIMIT;
use crate::varint;

pub(super) struct StreamRecv {
    /// None once this side has asked for no more of it.
    data: Option<Gathered>,
    fin_offset: Option<u64>,
    highest_offset: u64,
}

#[derive(Default)]
struct Gathered {
    asm: Reasm,
    buf: Vec<u8>,
}

impl Default for StreamRecv {
    fn default() -> Self {
        Self {
            data: Some(Gathered::default()),
            fin_offset: None,
            highest_offset: 0,
        }
    }
}

impl StreamRecv {
    fn held(&self) -> usize {
        self.data.as_ref().map_or(0, Gathered::held)
    }

    fn is_whole(&self) -> bool {
        match &self.data {
            Some(data) => self.fin_offset == Some(data.asm.recv_offset),
            // Kept past its end only while some of it is still in `arrived`.
            None => self.fin_offset.is_some(),
        }
    }

    fn handed_on(&self) -> u64 {
        let data = self.data.as_ref();
        data.map_or(self.highest_offset, Gathered::handed_on)
    }
}

impl Gathered {
    fn held(&self) -> usize {
        self.asm.retained_payload_bytes() + self.buf.capacity()
    }

    fn handed_on(&self) -> u64 {
        self.asm.recv_offset - self.buf.len() as u64
    }
}

/// RFC 9000: every stream draws on it up to its highest offset.
pub(super) struct RecvWindow {
    limit: u64,
    received: u64,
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

    fn receive(&mut self, bytes: u64) -> Result<(), QuicError> {
        if bytes > self.limit - self.received {
            return Err(QuicError::FlowControl);
        }
        self.received += bytes;
        self.untaken += bytes;
        Ok(())
    }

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
    pub fn read_streams_as_they_arrive(&mut self) {
        self.whole_streams = false;
    }

    pub(super) fn check_recv_stream(&mut self, id: u64) -> Result<(), QuicError> {
        if !self.initiated_locally(id) {
            return self.open_peer_stream(id);
        }
        if id & 0x02 != 0 || !self.opened_locally(id) {
            return Err(QuicError::StreamState);
        }
        Ok(())
    }

    /// RFC 9000: a stream opens every lower one of its kind.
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

    fn recv_stream_ended(&self, id: u64) -> bool {
        self.ended_recv.contains(id)
    }

    fn end_recv(&mut self, id: u64) {
        self.ended_recv.insert(id);
        self.retire_peer_stream(id);
    }

    /// RFC 9000 lets a stream whose data has all come be read as if it were not reset.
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
            handed_on = stream.handed_on();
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

    /// RFC 9000: the final size is the bytes sent, not the bytes queued.
    fn abort_send(&mut self, id: u64, error_code: u64) {
        let final_size = self.send_streams.stop(id);
        self.ended_send.insert(id);
        self.out_frames_app.push(Frame::ResetStream {
            id,
            error_code,
            final_size,
        });
    }

    fn send_part_ended(&self, id: u64) -> bool {
        self.ended_send.contains(id)
    }

    fn has_sent_all(&self, id: u64) -> bool {
        let stream = self.send_streams.get(id);
        self.send_part_ended(id) && !stream.is_some_and(SendStream::has_unsent)
    }

    /// Called as each part ends; the later call retires it.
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

    pub const PEER_STREAM_BYTES: usize = CountedMap::<u64, StreamRecv>::LEAST_ENTRY_BYTES
        + CountedMap::<u64, SendStream>::LEAST_ENTRY_BYTES;

    pub fn recent_stream(&self, low: u32) -> u64 {
        let last = self.peer_opened_bidi.saturating_sub(1);
        let since = (last as u32).wrapping_sub(low);
        last.saturating_sub(u64::from(since)) << 2
    }

    pub(crate) fn first_unopened_stream(&self) -> u64 {
        self.peer_opened_bidi << 2
    }

    /// RFC 9000: the limit never goes down. Raised at half, so it rarely needs a packet.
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

    /// Raised at half, like `allow_peer_streams`.
    pub fn allow_peer_data(&mut self, window: u64) {
        if self.is_closed() {
            return;
        }
        if let Some(limit) = self.recv_window.raise(window) {
            self.queue_superseding(Frame::MaxData(limit));
        }
    }

    pub fn untaken_stream_bytes(&self) -> u64 {
        self.recv_window.untaken
    }

    fn data_taken(&mut self) {
        if self.role == Role::Client {
            self.allow_peer_data(self.client_window);
        }
    }

    /// RFC 9000: these frames can also open a peer's bidirectional stream.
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

    pub(super) fn on_max_stream_data(&mut self, id: u64, max: u64) -> Result<(), QuicError> {
        self.check_send_stream_frame(id)?;
        let limit = self.stream_send_limit(id, self.send_streams.peer_max(id));
        if max <= limit || self.has_sent_all(id) {
            return Ok(());
        }
        self.send_streams.raise_limit(id, max);
        Ok(())
    }

    /// Most queries come whole in one frame.
    pub(super) fn on_stream(
        &mut self,
        id: u64,
        offset: u64,
        fin: bool,
        data: Vec<u8>,
    ) -> Result<(), QuicError> {
        if self.recv_stream_ended(id) {
            self.on_client_probe();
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
        let more = end.saturating_sub(sr.highest_offset);
        self.recv_window.receive(more)?;
        sr.highest_offset += more;
        let (held, was_whole) = (sr.held(), sr.is_whole());
        if fin {
            sr.fin_offset = Some(end);
        }
        let Some(Gathered { asm, buf }) = &mut sr.data else {
            self.recv_window.untaken -= more;
            if fin && !was_whole {
                self.remove_recv_stream(id);
                self.end_recv(id);
            }
            self.data_taken();
            return Ok(());
        };
        let mut newly = asm.push(offset, data)?;
        if whole {
            if buf.is_empty() {
                *buf = std::mem::take(&mut newly);
                // Data joined from pieces can have room to spare.
                buf.shrink_to(message_end(buf).unwrap_or(usize::MAX));
            } else {
                let end = message_end(buf).unwrap_or(usize::MAX);
                extend_within(buf, &newly, end);
            }
        }
        let ended = !was_whole && sr.is_whole();
        self.recv_payload = self.recv_payload - held + sr.held();

        if !whole {
            if !newly.is_empty() || ended {
                self.arrive(id, newly, ended);
            }
        } else if ended {
            if let Some(data) = self.remove_recv_stream(id).and_then(|stream| stream.data) {
                self.end_recv(id);
                self.arrive(id, data.buf, true);
            }
        }
        Ok(())
    }

    fn arrive(&mut self, id: u64, data: Vec<u8>, fin: bool) {
        self.recv_payload += data.capacity();
        self.arrived.push_back((id, data, fin));
    }

    /// RFC 9250: a length prefix that does not match is DOQ_PROTOCOL_ERROR.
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

    /// Past the peer's stream limit the frame would be taken as a violation.
    pub fn stop_sending(&mut self, id: u64, error_code: u64) {
        if self.is_closed() || self.recv_stream_ended(id) || !self.peer_allows_stream(id) {
            return;
        }
        let stream = self.streams.entry(id).or_default();
        let whole = stream.is_whole();
        let Some(data) = stream.data.take() else {
            return;
        };
        let ends = stream.fin_offset.is_some();
        self.recv_window.untaken -= stream.highest_offset - data.handed_on();
        self.recv_payload -= data.held();
        if !whole {
            if ends {
                self.remove_recv_stream(id);
                self.end_recv(id);
            }
            self.queue_app_frame(Frame::StopSending { id, error_code });
        }
        self.data_taken();
    }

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
            // One that came whole in one frame was never listed; any other left out was reset.
            let wanted = match self.streams.get(&id) {
                Some(stream) => stream.data.is_some(),
                None => fin,
            };
            if fin && self.remove_recv_stream(id).is_some() {
                self.end_recv(id);
            }
            if wanted {
                return Some((id, data, fin));
            }
        }
        None
    }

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

    fn opened_locally(&self, id: u64) -> bool {
        id >> 2 < self.opened[usize::from(id & 0x02 != 0)]
    }

    fn open_locally(&mut self, id: u64) {
        if self.initiated_locally(id) {
            let opened = &mut self.opened[usize::from(id & 0x02 != 0)];
            *opened = (*opened).max((id >> 2) + 1);
        }
    }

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

    fn stream_send_limit(&self, id: u64, raised: u64) -> u64 {
        let ours = self.initiated_locally(id);
        raised.max(self.peer_stream_windows.first(id, ours))
    }

    fn peer_allows_stream(&self, id: u64) -> bool {
        let allowed = if id & 0x02 != 0 {
            self.peer_max_streams_uni
        } else {
            self.peer_max_streams_bidi
        };
        !self.initiated_locally(id) || id >> 2 < allowed
    }

    pub(super) fn has_stream_turn(&mut self) -> bool {
        let streams = &mut self.send_streams;
        streams.has_turn()
            && (self.send_total < self.peer_max_data
                || streams.first_turn().is_some_and(|next| next.remaining == 0))
    }

    /// A stream short of credit waits out of turn until the peer raises its limit.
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

    pub fn send_stream(&mut self, id: u64, data: &[u8], fin: bool) -> Result<(), QuicError> {
        self.send_stream_owned(id, data.to_vec(), fin)
    }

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
