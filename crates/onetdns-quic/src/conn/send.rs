use onetdns_tls::aead::TAG_LEN;

use super::close::Cause;
use super::queue::{FrameQueue, OutFrame, SentPackets};
use super::recovery::{is_ack_eliciting, is_retransmittable};
use super::sending::SendStreams;
use super::spaces::{SpaceState, APP, HANDSHAKE, INITIAL};
use super::{Connection, Role};
use crate::frame::{self, Frame};
use crate::packet::{self, ptype, Header, Unsealed};
use crate::sizes::{MAX_DATAGRAM, MIN_INITIAL_DATAGRAM, PN_LEN};
use crate::varint;

impl Connection {
    /// Empty unless the server sent a Retry.
    pub(super) fn retry_token(&self) -> &[u8] {
        let opening = self.opening.as_ref();
        opening.map_or(&[], |opening| &opening.retry_token)
    }

    pub(super) fn long_header(&self, kind: u8) -> Header<'_> {
        Header::Long {
            ptype: kind,
            dcid: &self.peer_cids.in_use.cid,
            scid: &self.local_cid,
            token: self.retry_token(),
        }
    }

    pub(super) fn one_rtt_header(&self) -> Header<'_> {
        Header::Short {
            dcid: &self.peer_cids.in_use.cid,
            key_phase: self.send_key_phase,
        }
    }

    fn build_long_packet(&mut self, space: usize, dg: &mut Datagram) -> bool {
        let window_open = self.can_send_new();
        let Some(state) = self.spaces.get(space) else {
            return false;
        };
        let has_frames = (window_open || self.probes > 0)
            && !(state.rtx.is_empty() && state.out_crypto.is_empty());
        if state.send_keys.is_none() || !(state.owes_ack(self.now_ms) || has_frames) {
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
        let mut ack_eliciting = false;
        let Some(state) = self.spaces.get_mut(space) else {
            return dg.abandon(start);
        };
        state.append_ack(dg.buf, self.now_ms, FRAMES_END);
        if has_frames {
            append_queued_frames(
                &mut state.rtx,
                dg.buf,
                &mut state.sent,
                &mut ack_eliciting,
                FRAMES_END,
                &self.send_streams,
            );
            append_crypto_chunk(state, dg.buf, &mut ack_eliciting, FRAMES_END);
        }
        if dg.buf.len() == packet.payload_start() {
            return dg.abandon(start);
        }
        state.seal(dg.buf, &packet);
        // RFC 9000: a client pads every Initial, a server only ack-eliciting ones.
        dg.padded |= space == INITIAL && (ack_eliciting || self.role == Role::Client);
        if ack_eliciting && !window_open {
            self.probes = self.probes.saturating_sub(1);
        }
        let len = (dg.buf.len() - start) as u64;
        self.track_sent(space, packet.pn(), ack_eliciting, len);
        true
    }

    fn build_short_packet(&mut self, dg: &mut Datagram) -> bool {
        let window_open = self.can_send_new();
        let stream_turn = self.has_stream_turn();
        let state = &self.spaces.app;
        let has_frames = (window_open || self.probes > 0)
            && !(state.rtx.is_empty()
                && state.out_crypto.is_empty()
                && self.out_limits.is_empty()
                && self.out_frames_app.is_empty()
                && !stream_turn);
        if state.send_keys.is_none() || !(state.owes_ack(self.now_ms) || has_frames) {
            return false;
        }
        if !self.one_rtt_key_ready() {
            // RFC 9001: the connection stops once its key may seal no more.
            self.enter_draining(Cause::Local);
            return false;
        }
        let start = dg.buf.len();
        let header = self.one_rtt_header();
        let Some(packet) = dg.begin(&header, self.spaces.app.next_pn) else {
            return dg.abandon(start);
        };
        let mut ack_eliciting = false;
        let state = &mut self.spaces.app;
        state.append_ack(dg.buf, self.now_ms, FRAMES_END);
        if has_frames {
            append_queued_frames(
                &mut state.rtx,
                dg.buf,
                &mut state.sent,
                &mut ack_eliciting,
                FRAMES_END,
                &self.send_streams,
            );
            append_crypto_chunk(state, dg.buf, &mut ack_eliciting, FRAMES_END);
            for queue in [&mut self.out_limits, &mut self.out_frames_app] {
                append_queued_frames(
                    queue,
                    dg.buf,
                    &mut state.sent,
                    &mut ack_eliciting,
                    FRAMES_END,
                    &self.send_streams,
                );
            }
            self.append_stream_frames(dg.buf, &mut ack_eliciting, FRAMES_END);
        }
        if dg.buf.len() == packet.payload_start() {
            return dg.abandon(start);
        }
        let padded = match dg.padded {
            true => FRAMES_END,
            false => FRAMES_END.min(dg.buf.len() + self.data_padding()),
        };
        dg.buf.resize(padded, 0);
        self.seal_one_rtt(dg.buf, &packet);
        dg.ended = true;
        if ack_eliciting && !window_open {
            self.probes = self.probes.saturating_sub(1);
        }
        for frame in self.spaces.app.sent.building() {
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
        self.track_sent(APP, packet.pn(), ack_eliciting, len);
        true
    }

    /// RFC 9250: a packet's length then tells only how many blocks its data fills.
    pub fn pad_stream_data(&mut self, block: usize) {
        self.data_block = block;
    }

    fn data_padding(&self) -> usize {
        if self.data_block == 0 {
            return 0;
        }
        let (mut data, mut padding) = (0, 0);
        for frame in self.spaces.app.sent.building() {
            if let OutFrame::Stream(range) = frame {
                data += range.len;
                padding += WIDEST_LENGTH_FIELD - varint::len(range.len as u64);
            }
        }
        padding + data.next_multiple_of(self.data_block) - data
    }

    fn build_zero_rtt_packet(&mut self, dg: &mut Datagram) -> bool {
        if !self.can_send_early() || !self.can_send_new() {
            return false;
        }
        let stream_turn = self.has_stream_turn();
        let opening = self.opening.as_ref();
        if opening.is_none_or(|opening| opening.early_frames.is_empty()) && !stream_turn {
            return false;
        }
        let start = dg.buf.len();
        let header = self.long_header(ptype::ZERO_RTT);
        let Some(packet) = dg.begin(&header, self.spaces.app.next_pn) else {
            return dg.abandon(start);
        };
        let Some(opening) = &mut self.opening else {
            return dg.abandon(start);
        };
        let mut ack_eliciting = false;
        append_queued_frames(
            &mut opening.early_frames,
            dg.buf,
            &mut self.spaces.app.sent,
            &mut ack_eliciting,
            FRAMES_END,
            &self.send_streams,
        );
        self.append_stream_frames(dg.buf, &mut ack_eliciting, FRAMES_END);
        if dg.buf.len() == packet.payload_start() {
            return dg.abandon(start);
        }
        let opening = self.opening.as_ref();
        let keys = opening.and_then(|opening| opening.early_keys.as_ref());
        packet::seal(keys.expect("can_send_early checked"), dg.buf, &packet);
        self.spaces.app.next_pn += 1;
        let len = (dg.buf.len() - start) as u64;
        self.track_sent(APP, packet.pn(), ack_eliciting, len);
        true
    }

    pub(super) fn discard_unsent_frames(&mut self) {
        self.out_frames_app.clear();
        self.out_limits.clear();
        self.opening = None;
        self.send_streams.clear();
        for space in self.spaces.iter_mut() {
            space.rtx.clear();
            space.sent.clear();
            space.out_crypto.clear();
        }
        self.bytes_in_flight = 0;
    }

    pub(super) fn has_unsent(&mut self) -> bool {
        let stream_turn = self.has_stream_turn();
        let opening = self.opening.as_ref();
        self.spaces
            .iter()
            .any(|space| !space.rtx.is_empty() || !space.out_crypto.is_empty())
            || !self.out_limits.is_empty()
            || !self.out_frames_app.is_empty()
            || opening.is_some_and(|opening| !opening.early_frames.is_empty())
            || stream_turn
    }

    pub fn next_datagram(&mut self, out: &mut Vec<u8>) -> bool {
        out.clear();
        if let Some(closed) = &mut self.closed {
            let period = closed.period_mut();
            return period.is_some_and(|period| period.next_datagram(out));
        }
        // The answer to a held hello also acknowledges it.
        if self.has_hello() || !self.may_send(MAX_DATAGRAM) {
            return false;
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
        // RFC 9001: a client drops Initial with its first Handshake packet.
        let sent_handshake = dg.buf.len() > start;
        if sent_handshake && self.role == Role::Client {
            self.discard_space(INITIAL);
        }
        while self.build_short_packet(&mut dg) {}
        if self.closed.is_some() || dg.buf.is_empty() {
            dg.buf.clear();
            // A PTO's probes go with the datagrams that follow it.
            self.probes = 0;
            self.rest();
            return false;
        }
        // Receivers drop the padding: its fixed bit is 0, so it is not a packet.
        if dg.padded && dg.buf.len() < MIN_INITIAL_DATAGRAM {
            dg.buf.resize(MIN_INITIAL_DATAGRAM, 0);
        }
        if let Some(credit) = self.amplification_credit() {
            credit.spend(dg.buf.len());
        }
        true
    }

    pub fn hurry_ack(&mut self) {
        self.spaces.app.hurry_ack();
    }

    pub fn ping(&mut self) {
        if !self.is_closed() {
            self.out_frames_app.push(Frame::Ping);
        }
    }

    /// Appending would grow the queue with every frame of a peer that sends no ACKs.
    pub(super) fn queue_superseding(&mut self, frame: Frame) {
        self.out_limits.supersede(frame);
    }

    pub(super) fn queue_app_frame(&mut self, f: Frame) {
        let early = self.can_send_early();
        match &mut self.opening {
            Some(opening) if early => {
                opening.early_backup.push(f.clone());
                opening.early_frames.push(f);
            }
            _ => self.out_frames_app.push(f),
        }
    }
}

/// The tag that seals the frames stays in the datagram.
const FRAMES_END: usize = MAX_DATAGRAM - TAG_LEN;

const WIDEST_LENGTH_FIELD: usize = varint::len(MAX_DATAGRAM as u64);

struct Datagram<'a> {
    buf: &'a mut Vec<u8>,
    padded: bool,
    /// A short header packet has no length and reads to the datagram's end.
    ended: bool,
}

impl Datagram<'_> {
    fn begin(&mut self, header: &Header<'_>, pn: u64) -> Option<Unsealed> {
        if self.ended || self.buf.len() + header.len(PN_LEN) + TAG_LEN >= MAX_DATAGRAM {
            return None;
        }
        self.buf.reserve_exact(MAX_DATAGRAM - self.buf.len());
        packet::begin(self.buf, header, pn, PN_LEN)
    }

    /// A later space never goes ahead of what did not fit.
    fn abandon(&mut self, start: usize) -> bool {
        self.buf.truncate(start);
        self.ended |= start > 0;
        false
    }
}

/// Cut to fit any packet's header, so a lost frame fits wherever it is resent.
fn append_queued_frames(
    queue: &mut FrameQueue,
    buf: &mut Vec<u8>,
    sent: &mut SentPackets,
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
            sent.keep(item);
        }
    }
}

fn append_crypto_chunk(
    space: &mut SpaceState,
    buf: &mut Vec<u8>,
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
    space.sent.keep(frame_value.into());
}

#[cfg(test)]
#[path = "../../tests/unit/conn/send.rs"]
mod tests;
