use super::cid::PeerCid;
use super::close::{Cause, PeerClose};
use super::error::{QuicDiagnostic, QuicError};
use super::spaces::{APP, HANDSHAKE, INITIAL};
use super::{Connection, Role};
use crate::cid::Cid;
use crate::frame::{self, Frame};
use crate::packet::{self, ptype};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PacketKind {
    Initial,
    Handshake,
    ZeroRtt,
    OneRtt,
}

impl PacketKind {
    /// RFC 9000.
    fn may_carry(self, frame: &Frame) -> bool {
        match frame {
            Frame::Padding(_) | Frame::Ping => true,
            Frame::Ack { .. } | Frame::Crypto { .. } => self != Self::ZeroRtt,
            Frame::HandshakeDone
            | Frame::PathResponse(_)
            | Frame::Other(frame::ftype::NEW_TOKEN) => self == Self::OneRtt,
            Frame::ConnectionClose {
                frame_type: Some(_),
                ..
            } => true,
            _ => matches!(self, Self::ZeroRtt | Self::OneRtt),
        }
    }
}

impl Connection {
    /// RFC 9000: on an error the caller still sends what `next_datagram` writes.
    pub fn recv_datagram(&mut self, dg: &mut [u8]) -> Result<(), QuicError> {
        if let Some(closed) = &mut self.closed {
            if let Some(period) = closed.period_mut() {
                period.answer(dg.len());
            }
            return Ok(());
        }
        let received = self.recv_packets(dg);
        if let Err(error) = &received {
            self.close_on_error(error.transport_code(), error);
        }
        received
    }

    /// A packet that does not decrypt is dropped in silence: an error would be a signal.
    #[expect(clippy::too_many_lines)]
    fn recv_packets(&mut self, dg: &mut [u8]) -> Result<(), QuicError> {
        let len = dg.len();
        if let Some(token) = &self.peer_cids.in_use.reset_token {
            if len >= 16 && ct_eq(&dg[len - 16..], token) {
                self.enter_draining(Cause::Reset);
                return Ok(());
            }
        }
        let mut pos = 0usize;
        while pos < len && !self.is_closed() {
            let rest = &mut dg[pos..];
            let first = rest[0];
            if first & 0x80 == 0 {
                if first & 0x40 == 0 {
                    break;
                }
                // RFC 9001. An ACK here would let the client drop its Handshake keys too early.
                if self.role == Role::Server && !self.handshake_complete {
                    break;
                }
                let Some((sp, phase_changed)) = self.unprotect_one_rtt(rest)? else {
                    break;
                };
                if phase_changed {
                    self.commit_key_update();
                }
                pos = len;
                if sp.reserved_bits != 0 {
                    return Err(QuicError::Frame);
                }
                self.process_packet_kind(APP, sp.pn, sp.payload, PacketKind::OneRtt)?;
            } else {
                if first & 0x40 == 0 {
                    break;
                }
                let ptype_val = (first & 0x30) >> 4;
                if ptype_val == ptype::RETRY {
                    self.handle_retry(rest);
                    break;
                }
                // A Handshake packet often follows one from the discarded Initial space.
                let Some(packet_len) = packet::long_packet_len(rest) else {
                    break;
                };
                let space = match ptype_val {
                    ptype::INITIAL => INITIAL,
                    ptype::HANDSHAKE => HANDSHAKE,

                    ptype::ZERO_RTT if self.role == Role::Server => APP,
                    _ => {
                        pos += packet_len;
                        continue;
                    }
                };

                if space == INITIAL {
                    let opening = self.opening.as_mut();
                    if let Some((cfg, tp)) = opening.and_then(|opening| opening.server.take()) {
                        let dcid = packet::destination_connection_id(rest, 0);
                        self.start_server(cfg, tp, dcid.unwrap_or_default())?;
                    }
                }
                let state = self.spaces.get(space);
                let keys = if ptype_val == ptype::ZERO_RTT {
                    let opening = self.opening.as_ref();
                    opening.and_then(|opening| opening.early_keys.as_ref())
                } else {
                    state.and_then(|state| state.recv_keys.as_ref())
                };
                let Some(keys) = keys else {
                    pos += packet_len;
                    continue;
                };
                let largest = state.and_then(|state| state.largest_recv).unwrap_or(0);
                let lp = match packet::unprotect_long(keys, rest, largest) {
                    Ok(lp) => lp,
                    Err(error) => {
                        self.note_diagnostic(QuicDiagnostic::LongPacketProtection);
                        self.note_unopened(error)?;
                        pos += packet_len;
                        continue;
                    }
                };
                pos += lp.consumed;

                if space == INITIAL {
                    // RFC 9000: a client discards a server Initial with a token.
                    if self.role == Role::Client && !lp.token.is_empty() {
                        continue;
                    }
                    // Only the first sets the destination: whoever knows the ID can forge one.
                    let scid = Cid::new(lp.scid);
                    if let (Some(opening), Some(scid)) = (&mut self.opening, scid) {
                        match opening.peer_scid {
                            None => {
                                opening.peer_scid = Some(scid);
                                self.peer_cids.in_use.cid = scid;
                            }
                            Some(first) if first != scid => continue,
                            Some(_) => {}
                        }
                    }
                }
                let kind = match ptype_val {
                    ptype::INITIAL => PacketKind::Initial,
                    ptype::HANDSHAKE => PacketKind::Handshake,
                    ptype::ZERO_RTT => PacketKind::ZeroRtt,
                    _ => unreachable!(),
                };
                if lp.reserved_bits != 0 {
                    return Err(QuicError::Frame);
                }
                self.process_packet_kind(space, lp.pn, lp.payload, kind)?;
            }
        }
        if self.is_closed() && pos < len {
            self.take_one_rtt_close(&mut dg[pos..]);
        }
        self.discard_finished_spaces();
        Ok(())
    }

    pub(super) fn process_packet_kind(
        &mut self,
        space: usize,
        pn: u64,
        payload: &[u8],
        kind: PacketKind,
    ) -> Result<(), QuicError> {
        let state = self.spaces.get_mut(space);
        if !state.is_some_and(|state| state.accept_packet_number(pn)) {
            return Ok(());
        }
        // RFC 9000 makes a packet without frames a protocol violation.
        if payload.is_empty() {
            return Err(QuicError::Frame);
        }
        let mut ack_eliciting = false;
        for frame in frame::frames(payload) {
            let frame = frame.ok_or(QuicError::FrameEncoding)?;
            if !kind.may_carry(&frame) {
                return Err(QuicError::Frame);
            }
            ack_eliciting |= !matches!(
                frame,
                Frame::Padding(_) | Frame::Ack { .. } | Frame::ConnectionClose { .. }
            );
            match frame {
                Frame::Padding(_) | Frame::Ping | Frame::PathResponse(_) => {}
                Frame::Ack {
                    largest,
                    delay,
                    first_range,
                    ranges,
                } => self.on_ack(space, largest, delay, first_range, &ranges)?,
                Frame::Crypto { offset, data } => self.on_crypto(space, offset, data)?,
                Frame::Stream {
                    id,
                    offset,
                    fin,
                    data,
                } => self.on_stream(id, offset, fin, data)?,
                Frame::ResetStream {
                    id,
                    error_code,
                    final_size,
                } => self.on_reset_stream(id, error_code, final_size)?,
                Frame::StopSending { id, error_code } => self.on_stop_sending(id, error_code)?,
                Frame::HandshakeDone | Frame::Other(frame::ftype::NEW_TOKEN)
                    if self.role != Role::Client =>
                {
                    return Err(QuicError::Frame);
                }
                Frame::HandshakeDone => self.handshake_confirmed = true,
                Frame::ConnectionClose {
                    error_code,
                    frame_type,
                    reason,
                } => {
                    self.enter_draining(Cause::Peer(PeerClose {
                        error_code,
                        frame_type,
                        reason,
                    }));
                    break;
                }
                Frame::PathChallenge(data) => self.queue_superseding(Frame::PathResponse(data)),
                Frame::MaxData(max) => self.peer_max_data = self.peer_max_data.max(max),
                Frame::MaxStreamData { id, max } => self.on_max_stream_data(id, max)?,
                Frame::MaxStreams { uni, max } => self.on_max_streams(uni, max),
                Frame::StreamDataBlocked { id, .. } => self.check_recv_stream(id)?,
                Frame::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    cid,
                    reset_token,
                } => {
                    let issued = PeerCid {
                        sequence,
                        cid,
                        reset_token: Some(reset_token),
                    };
                    self.on_new_connection_id(issued, retire_prior_to)?;
                }
                Frame::RetireConnectionId(_) => {
                    // RFC 9000: the ID a packet came to cannot be retired, and no other was issued.
                    return Err(QuicError::Frame);
                }
                Frame::Other(_) => {}
            }
        }
        if let Some(state) = self.spaces.get_mut(space) {
            state.ack_pending |= ack_eliciting;
        }
        self.last_activity_ms = self.now_ms;
        self.sent_since_receive = false;
        Ok(())
    }
}

/// A timing leak would give a reset token away byte by byte.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

#[cfg(test)]
#[path = "../../tests/unit/conn/recv.rs"]
mod tests;
