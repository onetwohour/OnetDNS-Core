//! Outgoing packets: ACKs, packet building and sealing, and coalescing packets into datagrams.

use super::limits::{
    CRYPTO_CHUNK, MAX_ACK_RANGES, MAX_DATAGRAM, MAX_LONG_HEADER_OVERHEAD, MAX_PACKET_PAYLOAD,
    MIN_INITIAL_DATAGRAM,
};
use super::queue::{keep_to_resend, FrameQueue, OutFrame};
use super::recovery::{is_ack_eliciting, is_retransmittable};
use super::sending::SendStreams;
use super::{Connection, Role, SpaceState, APP, HANDSHAKE, INITIAL};
use crate::frame::{self, Frame};
use crate::packet::{self, ptype};
use crate::varint;

impl Connection {
    fn build_ack(&mut self, space: usize) -> Option<Frame> {
        let mut sorted = std::mem::take(&mut self.spaces[space].recv_pns);
        if sorted.is_empty() {
            return None;
        }
        sorted.sort_unstable();
        sorted.dedup();
        let &largest = sorted.last()?;

        let mut first_range = 0u64;
        let mut i = sorted.len() - 1;
        while i > 0 && sorted[i - 1] + 1 == sorted[i] {
            first_range += 1;
            i -= 1;
        }
        let mut ranges = Vec::new();
        let mut previous_low = sorted[i];
        while i > 0 && ranges.len() < MAX_ACK_RANGES {
            let next_high = sorted[i - 1];
            i -= 1;
            while i > 0 && sorted[i - 1] + 1 == sorted[i] {
                i -= 1;
            }
            let next_low = sorted[i];
            ranges.push((previous_low - next_high - 2, next_high - next_low));
            previous_low = next_low;
        }
        Some(Frame::Ack {
            largest,
            delay: 0,
            first_range,
            ranges,
        })
    }

    /// `probe` counts the probe packets left that may exceed the congestion window; one is used
    /// when this packet does. `payload` is where the frames are written, reused across packets.
    fn build_long_packet(
        &mut self,
        space: usize,
        pad_to: usize,
        probe: &mut u8,
        payload: &mut Vec<u8>,
    ) -> Option<Vec<u8>> {
        self.spaces[space].send_keys.as_ref()?;
        payload.clear();
        let mut rtx_frames: Vec<OutFrame> = Vec::new();
        let mut ack_eliciting = false;
        let budget = if space == INITIAL {
            initial_payload_budget(&self.retry_token)
        } else {
            MAX_PACKET_PAYLOAD
        };

        if self.spaces[space].ack_pending {
            if let Some(ack) = self.build_ack(space) {
                frame::encode(payload, &ack);
            }
            self.spaces[space].ack_pending = false;
        }
        let window_open = self.can_send_new();
        if window_open || *probe > 0 {
            append_queued_frames(
                &mut self.spaces[space].rtx,
                payload,
                &mut rtx_frames,
                &mut ack_eliciting,
                budget,
                &self.send_streams,
            );

            append_crypto_chunk(
                &mut self.spaces[space],
                payload,
                &mut rtx_frames,
                &mut ack_eliciting,
                budget,
            );
        }
        if payload.is_empty() {
            return None;
        }
        let pn = self.spaces[space].next_pn;
        let pkt = self.seal_long(space, pn, payload, pad_to)?;
        self.spaces[space].next_pn += 1;
        if ack_eliciting && !window_open {
            *probe = probe.saturating_sub(1);
        }
        self.track_sent(space, pn, ack_eliciting, pkt.len() as u64, rtx_frames);
        Some(pkt)
    }

    /// Seals `payload` as packet `pn` of an Initial or Handshake space, first padding it with
    /// PADDING frames so the packet is `pad_to` long. The length field takes its shortest form, so
    /// when padding makes it a byte longer the payload is padded that much less. None without keys.
    pub(super) fn seal_long(
        &self,
        space: usize,
        pn: u64,
        payload: &mut Vec<u8>,
        pad_to: usize,
    ) -> Option<Vec<u8>> {
        let keys = self.spaces[space].send_keys.as_ref()?;
        let (ptype_val, token): (u8, &[u8]) = if space == INITIAL {
            (ptype::INITIAL, &self.retry_token)
        } else {
            (ptype::HANDSHAKE, &[])
        };
        let (dcid, scid) = (&self.remote_cid, &self.local_cid);
        let len = |payload_len| {
            packet::protected_long_len(
                ptype_val,
                dcid.len(),
                scid.len(),
                token.len(),
                4,
                payload_len,
            )
        };
        let unpadded = len(payload.len());
        if unpadded < pad_to {
            let padded = payload.len() + (pad_to - unpadded);
            payload.resize(padded - (len(padded) - pad_to), 0);
        }
        Some(packet::protect_long(
            keys, ptype_val, dcid, scid, token, pn, 4, payload,
        ))
    }

    /// `probe` and `payload` work as in build_long_packet.
    fn build_short_packet(&mut self, probe: &mut u8, payload: &mut Vec<u8>) -> Option<Vec<u8>> {
        self.spaces[APP].send_keys.as_ref()?;
        payload.clear();
        let mut rtx_frames: Vec<OutFrame> = Vec::new();
        let mut ack_eliciting = false;

        if self.spaces[APP].ack_pending {
            if let Some(ack) = self.build_ack(APP) {
                frame::encode(payload, &ack);
            }
            self.spaces[APP].ack_pending = false;
        }

        let window_open = self.can_send_new();
        if window_open || *probe > 0 {
            append_queued_frames(
                &mut self.spaces[APP].rtx,
                payload,
                &mut rtx_frames,
                &mut ack_eliciting,
                MAX_PACKET_PAYLOAD,
                &self.send_streams,
            );

            append_crypto_chunk(
                &mut self.spaces[APP],
                payload,
                &mut rtx_frames,
                &mut ack_eliciting,
                MAX_PACKET_PAYLOAD,
            );

            for queue in [&mut self.out_limits, &mut self.out_frames_app] {
                append_queued_frames(
                    queue,
                    payload,
                    &mut rtx_frames,
                    &mut ack_eliciting,
                    MAX_PACKET_PAYLOAD,
                    &self.send_streams,
                );
            }
            self.append_stream_frames(
                payload,
                &mut rtx_frames,
                &mut ack_eliciting,
                MAX_PACKET_PAYLOAD,
            );
        }
        if payload.is_empty() {
            return None;
        }
        let Some((pn, pkt)) = self.protect_one_rtt(payload) else {
            // RFC 9001 has a connection stop once its key may seal no more packets.
            self.enter_draining();
            return None;
        };
        if ack_eliciting && !window_open {
            *probe = probe.saturating_sub(1);
        }
        for frame in &rtx_frames {
            if let OutFrame::Frame(Frame::MaxStreams { uni, max }) = *frame {
                let sent = if uni {
                    &mut self.sent_max_streams_uni
                } else {
                    &mut self.sent_max_streams_bidi
                };
                *sent = (*sent).max(max);
            }
        }
        self.track_sent(APP, pn, ack_eliciting, pkt.len() as u64, rtx_frames);
        Some(pkt)
    }

    /// `payload` works as in build_long_packet.
    fn build_zero_rtt_packet(&mut self, payload: &mut Vec<u8>) -> Option<Vec<u8>> {
        if !self.can_send_early()
            || !self.can_send_new()
            || (self.out_frames_early.is_empty() && !self.send_streams.has_turn())
        {
            return None;
        }
        payload.clear();
        let mut rtx_frames: Vec<OutFrame> = Vec::new();
        let mut ack_eliciting = false;
        append_queued_frames(
            &mut self.out_frames_early,
            payload,
            &mut rtx_frames,
            &mut ack_eliciting,
            MAX_PACKET_PAYLOAD,
            &self.send_streams,
        );
        self.append_stream_frames(
            payload,
            &mut rtx_frames,
            &mut ack_eliciting,
            MAX_PACKET_PAYLOAD,
        );
        if payload.is_empty() {
            return None;
        }
        let pn = self.spaces[APP].next_pn;
        self.spaces[APP].next_pn += 1;
        let keys = self.early_send_keys.as_ref()?;
        let pkt = packet::protect_long(
            keys,
            ptype::ZERO_RTT,
            &self.remote_cid,
            &self.local_cid,
            &[],
            pn,
            4,
            payload,
        );
        self.early_sent = true;
        self.track_sent(APP, pn, ack_eliciting, pkt.len() as u64, rtx_frames);
        Some(pkt)
    }

    /// Also drops unsent handshake data.
    pub(super) fn discard_send_output(&mut self) {
        self.out_datagrams.clear();
        self.discard_unsent_frames();
    }

    /// A closed connection sends nothing but the close datagram; kept, these would only hold the
    /// listener's memory budget through the closing period.
    pub(super) fn discard_unsent_frames(&mut self) {
        self.out_frames_app.clear();
        self.out_limits.clear();
        self.out_frames_early.clear();
        self.early_backup.clear();
        self.send_streams.clear();
        for space in &mut self.spaces {
            space.rtx.clear();
            space.sent.clear();
            space.out_crypto.clear();
        }
        self.bytes_in_flight = 0;
    }

    pub(super) fn flush(&mut self) {
        self.flush_packets(0);
    }

    /// Ack-eliciting data that waits only for the congestion window or the burst credit, as far as
    /// the queues tell without building a packet.
    pub(super) fn has_unsent(&self) -> bool {
        self.spaces
            .iter()
            .any(|space| !space.rtx.is_empty() || !space.out_crypto.is_empty())
            || !self.out_limits.is_empty()
            || !self.out_frames_app.is_empty()
            || !self.out_frames_early.is_empty()
            || self.send_total < self.peer_max_data && self.send_streams.has_turn()
    }

    /// `probe` is how many packets may exceed the congestion window; only PTO probes pass a nonzero
    /// value. A probe blocked by the window would stall recovery: the window opens only on
    /// acknowledgments, which come only after a probe goes out.
    pub(super) fn flush_packets(&mut self, mut probe: u8) {
        if self.closed {
            return;
        }
        self.refill_burst_credit();
        // Short header, Initial, packet bytes.
        let mut packets: Vec<(bool, bool, Vec<u8>)> = Vec::new();
        let mut payload = Vec::new();

        // A hello with a post-quantum key share does not fit one packet, so Initial packets are
        // built until the data runs out. Packet numbers continue after a Retry, so the
        // connection's first Initial and the first one after a Retry are told apart by whether
        // they carry the ClientHello from the start, not by number.
        loop {
            let pad = if self.role == Role::Client && self.spaces[INITIAL].send_crypto_offset == 0 {
                MIN_INITIAL_DATAGRAM
            } else {
                0
            };
            let Some(p) = self.build_long_packet(INITIAL, pad, &mut probe, &mut payload) else {
                break;
            };
            packets.push((false, true, p));
        }

        while let Some(p) = self.build_zero_rtt_packet(&mut payload) {
            packets.push((false, false, p));
        }
        let mut sent_handshake = false;
        while let Some(p) = self.build_long_packet(HANDSHAKE, 0, &mut probe, &mut payload) {
            sent_handshake = true;
            packets.push((false, false, p));
        }
        // Under RFC 9001 a client drops Initial when it first sends a Handshake packet. Initial
        // packets already built still go in this datagram.
        if sent_handshake && self.role == Role::Client && !self.spaces[INITIAL].discarded {
            self.discard_space(INITIAL);
        }
        while let Some(p) = self.build_short_packet(&mut probe, &mut payload) {
            packets.push((true, false, p));
        }
        // Building stops the connection when its key may seal no more packets.
        if packets.is_empty() || self.closed {
            return;
        }

        // A short header packet has no length field and reads to the end of the datagram, so it
        // goes last and no padding can follow it. A datagram carrying an Initial therefore gets no
        // short header packet; that goes separately.
        let mut dg = Vec::new();
        let mut dg_has_initial = false;
        for (is_short, is_initial, p) in packets {
            let full = dg.len() + p.len() > MAX_DATAGRAM;
            if !dg.is_empty() && (full || (is_short && dg_has_initial)) {
                self.queue_datagram(std::mem::take(&mut dg), dg_has_initial);
                dg_has_initial = false;
            }
            if dg.is_empty() {
                dg = p;
            } else {
                dg.extend_from_slice(&p);
            }
            dg_has_initial |= is_initial;
            if is_short {
                self.queue_datagram(std::mem::take(&mut dg), false);
            }
        }
        if !dg.is_empty() {
            self.queue_datagram(dg, dg_has_initial);
        }
    }

    /// Pads a datagram carrying an Initial to MIN_INITIAL_DATAGRAM. Padding goes only after long
    /// header packets; receivers drop those bytes, whose fixed bit is 0, as not a packet.
    fn queue_datagram(&mut self, mut dg: Vec<u8>, carries_initial: bool) {
        if carries_initial && dg.len() < MIN_INITIAL_DATAGRAM {
            dg.resize(MIN_INITIAL_DATAGRAM, 0);
        }
        self.out_datagrams.push_back(dg);
    }

    /// Packets are built here, from everything pending once the datagrams built before are taken.
    /// Calls that produce frames only queue them, so the frames of one step share a packet.
    pub fn next_datagram(&mut self) -> Option<Vec<u8>> {
        if self.out_datagrams.is_empty() {
            self.flush();
        }
        self.out_datagrams.pop_front()
    }

    /// Queues a PING, which the peer must acknowledge, for the next 1-RTT packet.
    pub fn ping(&mut self) {
        if !self.closed {
            self.out_frames_app.push(Frame::Ping);
        }
    }

    /// Replaces the queued frame the new one makes stale. While a peer withholds acknowledgments
    /// the queue does not drain, and appending would grow it with every frame the peer sends.
    pub(super) fn queue_superseding(&mut self, frame: Frame) {
        self.out_limits.supersede(frame);
    }

    pub(super) fn queue_app_frame(&mut self, f: Frame) {
        if self.can_send_early() {
            self.early_backup.push(f.clone());
            self.out_frames_early.push(f);
        } else {
            self.out_frames_app.push(f);
        }
    }
}

/// Frame bytes for an Initial carrying this token; without the reduction, an Initial after a Retry
/// would exceed MAX_DATAGRAM.
fn initial_payload_budget(token: &[u8]) -> usize {
    let token_field = varint::len(token.len() as u64) + token.len();
    MAX_DATAGRAM
        .saturating_sub(MAX_LONG_HEADER_OVERHEAD + token_field)
        .min(MAX_PACKET_PAYLOAD)
}

/// Takes frames from the front while they fit. A range of stream data whose stream was stopped
/// since has no data left and is dropped here, rather than searched out when STOP_SENDING arrives.
fn append_queued_frames(
    queue: &mut FrameQueue,
    payload: &mut Vec<u8>,
    retransmittable: &mut Vec<OutFrame>,
    ack_eliciting: &mut bool,
    max_payload: usize,
    streams: &SendStreams,
) {
    while payload.len() < max_payload {
        let Some(item) = queue.pop_front() else {
            break;
        };
        let start = payload.len();
        match &item {
            OutFrame::Frame(frame_value) => frame::encode(payload, frame_value),
            OutFrame::Stream(range) => {
                let Some(data) = streams.resend(range) else {
                    continue;
                };
                frame::encode_stream(payload, range.id, range.offset, range.fin, data);
            }
        }
        if payload.len() > max_payload {
            payload.truncate(start);
            queue.push_front(item);
            break;
        }
        if is_ack_eliciting(&item) {
            *ack_eliciting = true;
        }
        if is_retransmittable(&item) {
            keep_to_resend(retransmittable, item);
        }
    }
}

fn append_crypto_chunk(
    space: &mut SpaceState,
    payload: &mut Vec<u8>,
    retransmittable: &mut Vec<OutFrame>,
    ack_eliciting: &mut bool,
    max_payload: usize,
) {
    let offset = space.send_crypto_offset;
    let room = max_payload.saturating_sub(payload.len() + 1 + varint::len(offset));
    let mut n = space.out_crypto.len().min(CRYPTO_CHUNK).min(room);
    while n > 0 && n + varint::len(n as u64) > room {
        n -= 1;
    }
    if n == 0 {
        return;
    }
    let frame_value = Frame::Crypto {
        offset,
        data: space.out_crypto.drain(..n).collect(),
    };
    space.send_crypto_offset = offset.saturating_add(n as u64);
    frame::encode(payload, &frame_value);
    *ack_eliciting = true;
    keep_to_resend(retransmittable, frame_value.into());
}

#[cfg(test)]
mod tests;
