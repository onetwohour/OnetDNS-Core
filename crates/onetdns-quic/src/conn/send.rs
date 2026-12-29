//! Outgoing packets: ACKs, packet building and sealing, and coalescing packets into datagrams.

use onetdns_tls::aead::TAG_LEN;

use super::limits::{MAX_ACK_RANGES, MAX_DATAGRAM, MIN_INITIAL_DATAGRAM, PN_LEN};
use super::queue::{keep_to_resend, FrameQueue, OutFrame};
use super::recovery::{is_ack_eliciting, is_retransmittable};
use super::sending::SendStreams;
use super::{Connection, Role, SpaceState, APP, HANDSHAKE, INITIAL};
use crate::frame::{self, Frame};
use crate::packet::{self, ptype, Header, Unsealed};
use crate::varint;

impl Connection {
    /// Acknowledges every packet in the replay window, not only those received since the last ACK,
    /// so losing an ACK does not make the peer count packets lost. Past [`MAX_ACK_RANGES`] ranges,
    /// the oldest are left out.
    fn build_ack(&self, space: usize) -> Option<Frame> {
        let state = &self.spaces[space];
        let largest = state.largest_recv?;
        let mut mask = state.recv_mask;
        let mut run = mask.trailing_ones();
        let first_range = u64::from(run).checked_sub(1)?;
        let mut ranges = Vec::new();
        while ranges.len() < MAX_ACK_RANGES {
            mask = mask.checked_shr(run).unwrap_or(0);
            if mask == 0 {
                break;
            }
            let gap = mask.trailing_zeros();
            mask >>= gap;
            run = mask.trailing_ones();
            ranges.push((u64::from(gap - 1), u64::from(run - 1)));
        }
        Some(Frame::Ack {
            largest,
            delay: 0,
            first_range,
            ranges,
        })
    }

    /// Writes the ACK the space owes when it fits before `limit`; otherwise it stays owed.
    fn append_ack(&mut self, space: usize, buf: &mut Vec<u8>, limit: usize) {
        if !self.spaces[space].ack_pending {
            return;
        }
        if let Some(ack) = self.build_ack(space) {
            if buf.len() + frame::encoded_len(&ack) > limit {
                return;
            }
            frame::encode(buf, &ack);
        }
        self.spaces[space].ack_pending = false;
    }

    /// The header of the next long header packet of type `kind`; only an Initial writes the token.
    pub(super) fn long_header(&self, kind: u8) -> Header<'_> {
        Header::Long {
            ptype: kind,
            dcid: &self.remote_cid,
            scid: &self.local_cid,
            token: &self.retry_token,
        }
    }

    pub(super) fn one_rtt_header(&self) -> Header<'_> {
        Header::Short {
            dcid: &self.remote_cid,
            key_phase: self.send_key_phase,
        }
    }

    /// Writes an Initial or Handshake packet into `dg`, saying whether it did. A packet past the
    /// congestion window uses one of the probes.
    fn build_long_packet(&mut self, space: usize, dg: &mut Datagram) -> bool {
        let window_open = self.can_send_new();
        let state = &self.spaces[space];
        let has_frames = (window_open || self.probes > 0)
            && !(state.rtx.is_empty() && state.out_crypto.is_empty());
        if state.send_keys.is_none() || !(state.ack_pending || has_frames) {
            return false;
        }
        let kind = if space == INITIAL {
            ptype::INITIAL
        } else {
            ptype::HANDSHAKE
        };
        let start = dg.buf.len();
        let header = self.long_header(kind);
        let Some(packet) = dg.begin(&header, state.next_pn) else {
            return dg.abandon(start);
        };
        let mut rtx_frames: Vec<OutFrame> = Vec::new();
        let mut ack_eliciting = false;
        self.append_ack(space, dg.buf, FRAMES_END);
        if has_frames {
            append_queued_frames(
                &mut self.spaces[space].rtx,
                dg.buf,
                &mut rtx_frames,
                &mut ack_eliciting,
                FRAMES_END,
                &self.send_streams,
            );
            append_crypto_chunk(
                &mut self.spaces[space],
                dg.buf,
                &mut rtx_frames,
                &mut ack_eliciting,
                FRAMES_END,
            );
        }
        if dg.buf.len() == packet.payload_start() {
            return dg.abandon(start);
        }
        let keys = self.spaces[space].send_keys.as_ref();
        packet::seal(keys.expect("Checked above"), dg.buf, &packet);
        self.spaces[space].next_pn += 1;
        // RFC 9000 has a client pad every datagram carrying an Initial, and a server only those
        // carrying an ack-eliciting one.
        dg.padded |= space == INITIAL && (ack_eliciting || self.role == Role::Client);
        if ack_eliciting && !window_open {
            self.probes = self.probes.saturating_sub(1);
        }
        let len = (dg.buf.len() - start) as u64;
        self.track_sent(space, packet.pn(), ack_eliciting, len, rtx_frames);
        true
    }

    /// Writes a 1-RTT packet into `dg`, saying whether it did; probes work as in
    /// build_long_packet.
    fn build_short_packet(&mut self, dg: &mut Datagram) -> bool {
        let window_open = self.can_send_new();
        let state = &self.spaces[APP];
        let has_frames = (window_open || self.probes > 0)
            && !(state.rtx.is_empty()
                && state.out_crypto.is_empty()
                && self.out_limits.is_empty()
                && self.out_frames_app.is_empty()
                && !self.send_streams.has_turn());
        if state.send_keys.is_none() || !(state.ack_pending || has_frames) {
            return false;
        }
        if !self.one_rtt_key_ready() {
            // RFC 9001 has a connection stop once its key may seal no more packets.
            self.enter_draining();
            return false;
        }
        let start = dg.buf.len();
        if dg.padded {
            return dg.abandon(start);
        }
        let header = self.one_rtt_header();
        let Some(packet) = dg.begin(&header, self.spaces[APP].next_pn) else {
            return dg.abandon(start);
        };
        let mut rtx_frames: Vec<OutFrame> = Vec::new();
        let mut ack_eliciting = false;
        self.append_ack(APP, dg.buf, FRAMES_END);
        if has_frames {
            append_queued_frames(
                &mut self.spaces[APP].rtx,
                dg.buf,
                &mut rtx_frames,
                &mut ack_eliciting,
                FRAMES_END,
                &self.send_streams,
            );
            append_crypto_chunk(
                &mut self.spaces[APP],
                dg.buf,
                &mut rtx_frames,
                &mut ack_eliciting,
                FRAMES_END,
            );
            for queue in [&mut self.out_limits, &mut self.out_frames_app] {
                append_queued_frames(
                    queue,
                    dg.buf,
                    &mut rtx_frames,
                    &mut ack_eliciting,
                    FRAMES_END,
                    &self.send_streams,
                );
            }
            self.append_stream_frames(dg.buf, &mut rtx_frames, &mut ack_eliciting, FRAMES_END);
        }
        if dg.buf.len() == packet.payload_start() {
            return dg.abandon(start);
        }
        self.seal_one_rtt(dg.buf, &packet);
        dg.ended = true;
        if ack_eliciting && !window_open {
            self.probes = self.probes.saturating_sub(1);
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
        let len = (dg.buf.len() - start) as u64;
        self.track_sent(APP, packet.pn(), ack_eliciting, len, rtx_frames);
        true
    }

    fn build_zero_rtt_packet(&mut self, dg: &mut Datagram) -> bool {
        if !self.can_send_early()
            || !self.can_send_new()
            || (self.out_frames_early.is_empty() && !self.send_streams.has_turn())
        {
            return false;
        }
        let start = dg.buf.len();
        let header = Header::Long {
            ptype: ptype::ZERO_RTT,
            dcid: &self.remote_cid,
            scid: &self.local_cid,
            token: &[],
        };
        let Some(packet) = dg.begin(&header, self.spaces[APP].next_pn) else {
            return dg.abandon(start);
        };
        let mut rtx_frames: Vec<OutFrame> = Vec::new();
        let mut ack_eliciting = false;
        append_queued_frames(
            &mut self.out_frames_early,
            dg.buf,
            &mut rtx_frames,
            &mut ack_eliciting,
            FRAMES_END,
            &self.send_streams,
        );
        self.append_stream_frames(dg.buf, &mut rtx_frames, &mut ack_eliciting, FRAMES_END);
        if dg.buf.len() == packet.payload_start() {
            return dg.abandon(start);
        }
        let keys = self.early_send_keys.as_ref();
        packet::seal(keys.expect("can_send_early checked"), dg.buf, &packet);
        self.spaces[APP].next_pn += 1;
        self.early_sent = true;
        let len = (dg.buf.len() - start) as u64;
        self.track_sent(APP, packet.pn(), ack_eliciting, len, rtx_frames);
        true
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

    /// Writes the next datagram into `out`, replacing what it held, and says whether there was one.
    /// Packets are built here from everything pending, so the frames that calls queue between two
    /// datagrams share a packet.
    pub fn next_datagram(&mut self, out: &mut Vec<u8>) -> bool {
        out.clear();
        if self.closed {
            return self.write_owed_close(out);
        }
        self.refill_burst_credit();
        let mut dg = Datagram {
            buf: out,
            padded: false,
            ended: false,
        };
        while self.build_long_packet(INITIAL, &mut dg) {}
        while self.build_zero_rtt_packet(&mut dg) {}
        let start = dg.buf.len();
        while self.build_long_packet(HANDSHAKE, &mut dg) {}
        // Under RFC 9001 a client drops Initial when it first sends a Handshake packet. Initial
        // packets already built still go out.
        let sent_handshake = dg.buf.len() > start;
        if sent_handshake && self.role == Role::Client && !self.spaces[INITIAL].discarded {
            self.discard_space(INITIAL);
        }
        while self.build_short_packet(&mut dg) {}
        // Building stops the connection when its key may seal no more packets.
        if self.closed || dg.buf.is_empty() {
            dg.buf.clear();
            // A PTO's probes go with the datagrams that follow it.
            self.probes = 0;
            return false;
        }
        // Padding goes only after long header packets; receivers drop those bytes, whose fixed bit
        // is 0, as not a packet.
        if dg.padded && dg.buf.len() < MIN_INITIAL_DATAGRAM {
            dg.buf.resize(MIN_INITIAL_DATAGRAM, 0);
        }
        true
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

/// Where the frames of any packet end, so the tag that seals them stays in the datagram.
const FRAMES_END: usize = MAX_DATAGRAM - TAG_LEN;

/// A datagram being filled with packets. Its buffer holds a whole datagram, so frames are written
/// and sealed in place.
struct Datagram<'a> {
    buf: &'a mut Vec<u8>,
    /// Padded to MIN_INITIAL_DATAGRAM once done, so no short header packet may join it.
    padded: bool,
    /// Nothing more may join: a short header packet has no length and reads to the datagram's
    /// end, padding included, or a packet did not fit.
    ended: bool,
}

impl Datagram<'_> {
    /// Writes the header of packet `pn` when the room left holds it and a frame.
    fn begin(&mut self, header: &Header<'_>, pn: u64) -> Option<Unsealed> {
        if self.ended || self.buf.len() + header.len(PN_LEN) + TAG_LEN >= MAX_DATAGRAM {
            return None;
        }
        self.buf.reserve_exact(MAX_DATAGRAM - self.buf.len());
        packet::begin(self.buf, header, pn, PN_LEN)
    }

    /// Drops the packet started at `start`, which got no frame. When packets came before it, the
    /// datagram ends there, so a later space never goes ahead of what did not fit.
    fn abandon(&mut self, start: usize) -> bool {
        self.buf.truncate(start);
        self.ended |= start > 0;
        false
    }
}

/// Takes frames from the front while they fit before `limit`. Stream and crypto data that does not
/// fit is cut there and the rest stays in front, so a lost frame fits the packet it is resent in
/// however that packet's header differs. A range of stream data whose stream was stopped since has
/// no data left and is dropped here, rather than searched out when STOP_SENDING arrives.
fn append_queued_frames(
    queue: &mut FrameQueue,
    buf: &mut Vec<u8>,
    retransmittable: &mut Vec<OutFrame>,
    ack_eliciting: &mut bool,
    limit: usize,
    streams: &SendStreams,
) {
    while let Some(mut item) = queue.pop_front() {
        let room = limit.saturating_sub(buf.len());
        match &mut item {
            OutFrame::Stream(range) => {
                let Some(data) = streams.resend(range) else {
                    continue;
                };
                let fits = frame::data_fits(frame::stream_fields(range.id, range.offset), room);
                // A frame without data says something only when it carries the FIN.
                let n = match fits {
                    Some(fits) if fits > 0 || data.is_empty() => data.len().min(fits),
                    _ => {
                        queue.push_front(item);
                        return;
                    }
                };
                if n < range.len {
                    queue.push_front(range.split_off(n).into());
                }
                frame::encode_stream(buf, range.id, range.offset, range.fin, &data[..n]);
            }
            OutFrame::Frame(Frame::Crypto { offset, data }) => {
                let fits = frame::data_fits(1 + varint::len(*offset), room).unwrap_or(0);
                let n = data.len().min(fits);
                if n == 0 {
                    queue.push_front(item);
                    return;
                }
                if n < data.len() {
                    let rest = Frame::Crypto {
                        offset: *offset + n as u64,
                        data: data.split_off(n),
                    };
                    queue.push_front(rest.into());
                }
                frame::encode_crypto(buf, *offset, data);
            }
            OutFrame::Frame(frame_value) => {
                if frame::encoded_len(frame_value) > room {
                    queue.push_front(item);
                    return;
                }
                frame::encode(buf, frame_value);
            }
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
    buf: &mut Vec<u8>,
    retransmittable: &mut Vec<OutFrame>,
    ack_eliciting: &mut bool,
    limit: usize,
) {
    let offset = space.send_crypto_offset;
    let room = limit.saturating_sub(buf.len());
    let fits = frame::data_fits(1 + varint::len(offset), room).unwrap_or(0);
    let n = space.out_crypto.len().min(fits);
    if n == 0 {
        return;
    }
    let frame_value = Frame::Crypto {
        offset,
        data: space.out_crypto.drain(..n).collect(),
    };
    space.send_crypto_offset = offset.saturating_add(n as u64);
    frame::encode(buf, &frame_value);
    *ack_eliciting = true;
    keep_to_resend(retransmittable, frame_value.into());
}

#[cfg(test)]
mod tests;
