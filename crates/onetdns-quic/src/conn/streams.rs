//! Streams: receiving and reassembling data, flow control credit, and queueing data to send.

use std::collections::HashMap;

use super::error::QuicError;
use super::limits::{
    MAX_CONNECTION_REASSEMBLY, MAX_CONNECTION_SEND_BUFFER, MAX_FLOW_CONTROL, MAX_PENDING_SEND_OPS,
    MAX_STREAMS_HARD, MAX_STREAM_REASSEMBLY, STREAM_FRAME_CHUNK,
};
use super::reassembly::Reasm;
use super::{Connection, Role};
use crate::frame::Frame;

#[derive(Default)]
pub(super) struct StreamRecv {
    pub(super) asm: Reasm,
    pub(super) buf: Vec<u8>,
    fin_offset: Option<u64>,
    done: bool,
    /// Counted for flow control.
    highest_offset: u64,
    /// Bytes the caller has taken.
    app_consumed: u64,
}

/// Waits for the window to open.
pub(super) struct PendingStreamSend {
    id: u64,
    offset: u64,
    pub(super) data: Vec<u8>,
    cursor: usize,
    fin: bool,
    /// Times this piece went into a packet.
    copies: usize,
}

impl Connection {
    /// Returns the initial window.
    ///
    /// StreamLimit when the peer opened more streams than allowed; StreamState for a send-only
    /// stream of this side or one of this side's streams not yet opened.
    pub(super) fn recv_stream_properties(&self, id: u64) -> Result<(bool, bool, u64), QuicError> {
        let peer_initiator = match self.role {
            Role::Server => 0u64,
            Role::Client => 1u64,
        };
        let initiated_by_peer = id & 0x01 == peer_initiator;
        let unidirectional = id & 0x02 != 0;

        if initiated_by_peer {
            self.check_peer_stream_limit(id)?;
        } else if unidirectional || !stream_range_contains(&self.opened_send_ranges, id) {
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
        stream_range_contains(&self.closed_recv_ranges, id)
    }

    fn mark_recv_stream_closed(&mut self, id: u64) {
        mark_stream_range(&mut self.closed_recv_ranges, id);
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

    /// Drops buffered data and settles flow control.
    pub(super) fn on_reset_stream(
        &mut self,
        id: u64,
        error_code: u64,
        final_size: u64,
    ) -> Result<(), QuicError> {
        if self.recv_stream_closed(id) {
            return Ok(());
        }
        let (initiated_by_peer, unidirectional, stream_limit) = self.recv_stream_properties(id)?;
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
        self.streams.remove(&id);
        self.local_stream_max.remove(&id);
        self.readable.retain(|(stream_id, _, _)| *stream_id != id);
        self.completed_streams
            .retain(|(stream_id, _)| *stream_id != id);
        self.mark_recv_stream_closed(id);
        self.replenish_recv_credit(
            final_size.saturating_sub(app_consumed),
            initiated_by_peer,
            unidirectional,
        );
        self.reset_streams.push((id, error_code));
        Ok(())
    }

    /// Drops pending sends and answers with RESET_STREAM, even for a peer stream that has carried
    /// no data yet.
    pub(super) fn on_stop_sending(&mut self, id: u64, error_code: u64) -> Result<(), QuicError> {
        self.check_send_stream_frame(id)?;
        if stream_range_contains(&self.stopped_send_ranges, id)
            || stream_range_contains(&self.closed_send_ranges, id)
        {
            return Ok(());
        }
        let final_size = self.send_offsets.remove(&id).unwrap_or(0);
        let remove_stream = |frame: &Frame| !matches!(frame, Frame::Stream { id: stream_id, .. } if *stream_id == id);
        self.pending_stream_sends.retain(|pending| pending.id != id);
        self.out_frames_app.retain(remove_stream);
        self.out_frames_early.retain(remove_stream);
        self.early_backup.retain(remove_stream);
        for space in &mut self.spaces {
            space.rtx.retain(remove_stream);
            for packet in &mut space.sent {
                packet.frames.retain(remove_stream);
            }
        }
        self.peer_stream_max.remove(&id);
        mark_stream_range(&mut self.stopped_send_ranges, id);
        self.out_frames_app.push(Frame::ResetStream {
            id,
            error_code,
            final_size,
        });
        Ok(())
    }

    /// Whether STOP_SENDING or MAX_STREAM_DATA, which refer to this side's sending part, may arrive
    /// for this stream. Under RFC 9000 those frames can also open a peer's bidirectional stream, so
    /// for a peer stream with no data yet only the stream limit is checked.
    ///
    /// StreamState for a stream this side only receives on, or one of this side's streams not yet
    /// opened; StreamLimit for a peer stream above the limit.
    fn check_send_stream_frame(&self, id: u64) -> Result<(), QuicError> {
        let local_initiator = match self.role {
            Role::Client => 0u64,
            Role::Server => 1u64,
        };
        if id & 0x01 == local_initiator {
            if stream_range_contains(&self.opened_send_ranges, id) {
                return Ok(());
            }
            return Err(QuicError::StreamState);
        }
        if id & 0x02 != 0 {
            return Err(QuicError::StreamState);
        }
        self.check_peer_stream_limit(id)
    }

    /// Retries sends blocked on the window.
    pub(super) fn on_max_stream_data(&mut self, id: u64, max: u64) -> Result<(), QuicError> {
        self.check_send_stream_frame(id)?;
        if stream_range_contains(&self.closed_send_ranges, id)
            || stream_range_contains(&self.stopped_send_ranges, id)
        {
            return Ok(());
        }
        if !self.peer_stream_max.contains_key(&id) && self.peer_stream_max.len() >= MAX_STREAMS_HARD
        {
            return Err(QuicError::StreamLimit);
        }
        self.peer_stream_max
            .entry(id)
            .and_modify(|current| *current = (*current).max(max))
            .or_insert(max);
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

        let (newly, fin_now, doq_buf) = {
            let sr = self.streams.entry(id).or_default();

            if let Some(f) = sr.fin_offset {
                if end > f {
                    return Err(QuicError::FinalSize);
                }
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
            let newly = sr.asm.push(offset, data, stream_limit)?;
            if sr.buf.len().saturating_add(newly.len()) > stream_limit as usize {
                return Err(QuicError::FlowControl);
            }
            sr.buf.extend_from_slice(&newly);
            if fin {
                if end < sr.highest_offset || end < sr.asm.recv_offset {
                    return Err(QuicError::FinalSize);
                }
                if let Some(existing) = sr.fin_offset {
                    if existing != end {
                        return Err(QuicError::FinalSize);
                    }
                }
                sr.fin_offset = Some(end);
            }
            let fin_now = matches!(sr.fin_offset, Some(f) if sr.asm.recv_offset == f);
            let doq_buf = if fin_now && !sr.done {
                sr.done = true;
                Some(std::mem::take(&mut sr.buf))
            } else {
                None
            };
            (newly, fin_now, doq_buf)
        };

        self.ensure_recv_stream_credit(id, stream_limit);

        if !newly.is_empty() || fin_now {
            self.readable.push((id, newly, fin_now));
        }
        if let Some(p) = doq_buf {
            self.completed_streams.push((id, p));
        }
        Ok(())
    }

    pub fn take_stream_requests(&mut self) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        let completed = std::mem::take(&mut self.completed_streams);
        let completed_ids: std::collections::HashSet<u64> =
            completed.iter().map(|(id, _)| *id).collect();
        self.readable
            .retain(|(id, _, _)| !completed_ids.contains(id));
        for (id, raw) in completed {
            self.release_recv_stream(id);
            if raw.len() < 2 {
                continue;
            }
            let len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
            if len == 0 || raw.len() != 2 + len {
                continue;
            }
            out.push((id, raw[2..].to_vec()));
        }
        // recv_datagram already sent the acknowledgments. The flow control update is not sent alone
        // here; it rides with the next response or query, avoiding an extra ack-eliciting packet.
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
        dns.reserve(2);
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
    /// arrives, and the caller drops it. Not sent for a stream already fully received or reset.
    pub fn stop_sending(&mut self, id: u64, error_code: u64) {
        if self.closed || self.recv_stream_closed(id) {
            return;
        }
        self.queue_app_frame(Frame::StopSending { id, error_code });
        self.flush();
    }

    #[cfg(test)]
    /// This implementation never resets its own sending streams; tests use this to simulate a peer
    /// that does. The final size is the bytes queued on the stream so far.
    pub(crate) fn send_reset_stream_for_test(&mut self, id: u64, error_code: u64) {
        let final_size = self.send_offsets.get(&id).copied().unwrap_or(0);
        self.queue_app_frame(Frame::ResetStream {
            id,
            error_code,
            final_size,
        });
        self.flush();
    }

    fn buffered_stream_send_bytes(&self) -> usize {
        fn frame_bytes(frame: &Frame) -> usize {
            match frame {
                Frame::Stream { data, .. } => data.len(),
                _ => 0,
            }
        }

        let framed = self
            .out_frames_app
            .iter()
            .chain(&self.out_frames_early)
            .chain(&self.early_backup)
            .chain(self.spaces.iter().flat_map(|space| space.rtx.iter()))
            .chain(
                self.spaces
                    .iter()
                    .flat_map(|space| space.sent.iter())
                    .flat_map(|packet| packet.frames.iter()),
            )
            .map(frame_bytes)
            .sum::<usize>();
        self.pending_stream_sends
            .iter()
            .fold(framed, |total, pending| {
                total.saturating_add(
                    pending
                        .data
                        .len()
                        .saturating_sub(pending.cursor)
                        .saturating_mul(pending.copies),
                )
            })
    }

    pub fn take_readable(&mut self) -> Vec<(u64, Vec<u8>, bool)> {
        let events = std::mem::take(&mut self.readable);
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
                stream.buf.clear();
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
        if !finished.is_empty() {
            self.completed_streams
                .retain(|(id, _)| !finished.contains(id));
            self.flush();
        }
        events
    }

    pub fn take_resets(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.reset_streams)
    }

    fn release_recv_stream(&mut self, id: u64) {
        let Some(stream) = self.streams.remove(&id) else {
            return;
        };
        let remaining = stream.highest_offset.saturating_sub(stream.app_consumed);
        self.recv_buffered = self.recv_buffered.saturating_sub(remaining);
        self.local_stream_max.remove(&id);
        self.mark_recv_stream_closed(id);
        let peer_initiator = match self.role {
            Role::Server => 0u64,
            Role::Client => 1u64,
        };
        self.replenish_recv_credit(remaining, id & 0x01 == peer_initiator, id & 0x02 != 0);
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

    fn replenish_recv_credit(
        &mut self,
        consumed: u64,
        initiated_by_peer: bool,
        unidirectional: bool,
    ) {
        self.replenish_connection_credit(consumed);
        if !initiated_by_peer {
            return;
        }
        if unidirectional {
            self.local_max_streams_uni = self
                .local_max_streams_uni
                .saturating_add(1)
                .min(MAX_FLOW_CONTROL);
            self.queue_superseding(Frame::MaxStreams {
                uni: true,
                max: self.local_max_streams_uni,
            });
        } else {
            self.local_max_streams_bidi = self
                .local_max_streams_bidi
                .saturating_add(1)
                .min(MAX_FLOW_CONTROL);
            self.queue_superseding(Frame::MaxStreams {
                uni: false,
                max: self.local_max_streams_bidi,
            });
        }
    }

    fn send_stream_properties(&self, id: u64) -> Result<(bool, bool, u64), QuicError> {
        if id >= (1u64 << 62) {
            return Err(QuicError::Frame);
        }
        let local_initiator = match self.role {
            Role::Client => 0u64,
            Role::Server => 1u64,
        };
        let initiated_locally = id & 0x01 == local_initiator;
        let unidirectional = id & 0x02 != 0;
        if unidirectional && !initiated_locally {
            return Err(QuicError::Frame);
        }
        if !initiated_locally && !self.streams.contains_key(&id) && !self.recv_stream_closed(id) {
            return Err(QuicError::StreamLimit);
        }
        let initial_stream_limit = self
            .peer_tp
            .as_ref()
            .or(self.early_peer_tp.as_ref())
            .map_or(0, |tp| {
                if unidirectional {
                    tp.initial_max_stream_data_uni
                } else if initiated_locally {
                    tp.initial_max_stream_data_bidi_remote
                } else {
                    tp.initial_max_stream_data_bidi_local
                }
            });
        Ok((initiated_locally, unidirectional, initial_stream_limit))
    }

    fn schedule_one_pending(&mut self, pending: &mut PendingStreamSend) -> (bool, bool) {
        let Ok((initiated_locally, unidirectional, initial_stream_limit)) =
            self.send_stream_properties(pending.id)
        else {
            return (false, true);
        };
        if initiated_locally {
            let stream_number = pending.id >> 2;
            let allowed = if unidirectional {
                self.peer_max_streams_uni
            } else {
                self.peer_max_streams_bidi
            };
            if stream_number >= allowed {
                return (false, false);
            }
        }
        let stream_limit = self
            .peer_stream_max
            .get(&pending.id)
            .copied()
            .unwrap_or(initial_stream_limit)
            .max(initial_stream_limit);
        let cursor = pending.cursor as u64;
        let Some(offset) = pending.offset.checked_add(cursor) else {
            return (false, true);
        };
        let remaining = pending.data.len().saturating_sub(pending.cursor);
        let send_len = if remaining == 0 {
            if offset > stream_limit {
                return (false, false);
            }
            0
        } else {
            let stream_credit = stream_limit.saturating_sub(offset);
            let connection_credit = self.peer_max_data.saturating_sub(self.send_total);
            let available = stream_credit
                .min(connection_credit)
                .min(STREAM_FRAME_CHUNK as u64);
            if available == 0 {
                return (false, false);
            }
            remaining.min(available as usize)
        };

        let end_cursor = pending.cursor + send_len;
        let done = end_cursor == pending.data.len();
        let fin = done && pending.fin;
        mark_stream_range(&mut self.opened_send_ranges, pending.id);
        self.queue_app_frame(Frame::Stream {
            id: pending.id,
            offset,
            fin,
            data: pending.data[pending.cursor..end_cursor].to_vec(),
        });
        pending.cursor = end_cursor;
        self.send_total = self.send_total.saturating_add(send_len as u64);
        if done && pending.fin {
            self.send_offsets.remove(&pending.id);
            self.peer_stream_max.remove(&pending.id);
            mark_stream_range(&mut self.closed_send_ranges, pending.id);
        }
        (true, done)
    }

    pub(super) fn schedule_pending_stream_sends(&mut self) {
        let mut blocked_streams = std::collections::HashSet::new();
        loop {
            let count = self.pending_stream_sends.len();
            if count == 0 {
                return;
            }
            let mut progressed = false;
            blocked_streams.clear();
            for _ in 0..count {
                let Some(mut pending) = self.pending_stream_sends.pop_front() else {
                    break;
                };
                if blocked_streams.contains(&pending.id) {
                    self.pending_stream_sends.push_back(pending);
                    continue;
                }
                let id = pending.id;
                let (made_progress, done) = self.schedule_one_pending(&mut pending);
                progressed |= made_progress;
                if !done {
                    blocked_streams.insert(id);
                    self.pending_stream_sends.push_back(pending);
                }
            }
            if !progressed {
                return;
            }
        }
    }

    /// Queued when the window is short.
    pub fn send_stream(&mut self, id: u64, data: &[u8], fin: bool) -> Result<(), QuicError> {
        self.send_stream_owned(id, data.to_vec(), fin)
    }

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
        if stream_range_contains(&self.stopped_send_ranges, id)
            || stream_range_contains(&self.closed_send_ranges, id)
            || stream_range_contains(&self.sealed_send_ranges, id)
        {
            return Err(QuicError::StreamClosed);
        }
        let copies = if !self.handshake_complete && self.early_send_keys.is_some() {
            2
        } else {
            1
        };
        let additional = data.len().saturating_mul(copies);
        if self.pending_stream_sends.len() >= MAX_PENDING_SEND_OPS
            || self.buffered_stream_send_bytes().saturating_add(additional)
                > MAX_CONNECTION_SEND_BUFFER
        {
            return Err(QuicError::FlowControl);
        }
        let offset = *self.send_offsets.get(&id).unwrap_or(&0);
        let data_len = u64::try_from(data.len()).map_err(|_| QuicError::FlowControl)?;
        let end = offset.checked_add(data_len).ok_or(QuicError::FlowControl)?;
        self.send_stream_properties(id)?;
        self.send_offsets.insert(id, end);
        if fin {
            mark_stream_range(&mut self.sealed_send_ranges, id);
        }
        self.pending_stream_sends.push_back(PendingStreamSend {
            id,
            offset,
            data,
            cursor: 0,
            fin,
            copies,
        });
        self.flush();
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

fn stream_range_contains(ranges: &[Vec<(u64, u64)>; 4], id: u64) -> bool {
    let number = id >> 2;
    ranges[(id & 0x03) as usize]
        .iter()
        .any(|&(low, high)| (low..=high).contains(&number))
}

/// Contiguous IDs merge into one range; an entry per ID would let a peer that opens many streams
/// drag memory along.
fn mark_stream_range(ranges: &mut [Vec<(u64, u64)>; 4], id: u64) {
    let number = id >> 2;
    let ranges = &mut ranges[(id & 0x03) as usize];
    let mut low = number;
    let mut high = number;
    let mut index = 0usize;
    while index < ranges.len() {
        let (range_low, range_high) = ranges[index];
        if range_high.saturating_add(1) < low {
            index += 1;
            continue;
        }
        if high.saturating_add(1) < range_low {
            break;
        }
        low = low.min(range_low);
        high = high.max(range_high);
        ranges.remove(index);
    }
    ranges.insert(index, (low, high));
}

#[cfg(test)]
mod tests;
