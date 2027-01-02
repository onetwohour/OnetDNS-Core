use super::cid::PeerCid;
use super::close::{Cause, PeerClose};
use super::error::{QuicDiagnostic, QuicError};
use super::limits::ACK_DELAY_MS;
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
        if let Some(credit) = self.amplification_credit() {
            credit.earn(dg.len());
        }
        let received = self.recv_packets(dg);
        if let Err(error) = &received {
            self.close_on_error(error.transport_code(), error);
        }
        received
    }

    fn recv_packets(&mut self, dg: &mut [u8]) -> Result<(), QuicError> {
        if let Some(token) = &self.peer_cids.in_use.reset_token {
            let last = dg.last_chunk::<16>();
            if last.is_some_and(|last| onetdns_core::ct_eq(last, token)) {
                self.enter_draining(Cause::Reset);
                return Ok(());
            }
        }
        if self.is_refused_by(dg) {
            self.close_silently(Cause::Version);
            return Ok(());
        }
        let mut pos = 0;
        while pos < dg.len() && !self.is_closed() {
            let rest = &mut dg[pos..];
            let taken = match rest[0] >> 6 {
                0b01 => self.recv_one_rtt(rest)?,
                0b11 => self.recv_long(rest)?,
                _ => None,
            };
            let Some(taken) = taken else { break };
            pos += taken;
        }
        if self.is_closed() && pos < dg.len() {
            self.take_one_rtt_close(&mut dg[pos..]);
        }
        self.discard_finished_spaces();
        Ok(())
    }

    /// A packet that does not decrypt is dropped in silence: an error would be a signal.
    fn recv_one_rtt(&mut self, rest: &mut [u8]) -> Result<Option<usize>, QuicError> {
        let taken = rest.len();
        let Some((packet, phase_changed)) = self.unprotect_one_rtt(rest)? else {
            return Ok(None);
        };
        if phase_changed {
            self.commit_key_update();
        }
        if packet.reserved_bits != 0 {
            return Err(QuicError::Frame);
        }
        self.process_packet_kind(APP, packet.pn, packet.payload, PacketKind::OneRtt)?;
        Ok(Some(taken))
    }

    fn recv_long(&mut self, rest: &mut [u8]) -> Result<Option<usize>, QuicError> {
        let packet_type = (rest[0] & 0x30) >> 4;
        if packet_type == ptype::RETRY {
            self.handle_retry(rest);
            return Ok(None);
        }
        // A Handshake packet often follows one from the discarded Initial space.
        let Some(len) = packet::long_packet_len(rest) else {
            return Ok(None);
        };
        let (space, kind) = match packet_type {
            ptype::INITIAL => (INITIAL, PacketKind::Initial),
            ptype::HANDSHAKE => (HANDSHAKE, PacketKind::Handshake),
            ptype::ZERO_RTT if self.role == Role::Server => (APP, PacketKind::ZeroRtt),
            _ => return Ok(Some(len)),
        };
        if kind == PacketKind::Initial {
            let opening = self.opening.as_mut();
            if let Some((cfg, tp)) = opening.and_then(|opening| opening.server.take()) {
                let dcid = packet::destination_connection_id(rest, 0);
                self.start_server(cfg, tp, dcid.unwrap_or_default())?;
            }
        }
        let state = self.spaces.get(space);
        let keys = if kind == PacketKind::ZeroRtt {
            let opening = self.opening.as_ref();
            opening.and_then(|opening| opening.early_keys.as_ref())
        } else {
            state.and_then(|state| state.recv_keys.as_ref())
        };
        let Some(keys) = keys else {
            return Ok(Some(len));
        };
        let largest = state.and_then(|state| state.largest_recv).unwrap_or(0);
        let packet = match packet::unprotect_long(keys, &mut rest[..len], largest) {
            Ok(packet) => packet,
            Err(error) => {
                self.note_diagnostic(QuicDiagnostic::LongPacketProtection);
                self.note_unopened(error)?;
                return Ok(Some(len));
            }
        };
        if kind == PacketKind::Initial && !self.accepts_initial(&packet) {
            return Ok(Some(len));
        }
        if packet.reserved_bits != 0 {
            return Err(QuicError::Frame);
        }
        self.process_packet_kind(space, packet.pn, packet.payload, kind)?;
        Ok(Some(len))
    }

    fn accepts_initial(&mut self, packet: &packet::LongPacket<'_>) -> bool {
        // RFC 9000: a client discards a server Initial with a token.
        if self.role == Role::Client && !packet.token.is_empty() {
            return false;
        }
        let (Some(opening), Some(scid)) = (&mut self.opening, Cid::new(packet.scid)) else {
            return true;
        };
        // Only the first sets the destination: whoever knows the ID can forge one.
        let first = *opening.peer_scid.get_or_insert_with(|| {
            self.peer_cids.in_use.cid = scid;
            scid
        });
        first == scid
    }

    pub(super) fn process_packet_kind(
        &mut self,
        space: usize,
        pn: u64,
        payload: &[u8],
        kind: PacketKind,
    ) -> Result<(), QuicError> {
        let now = self.now_ms;
        let state = self.spaces.get_mut(space);
        if !state.is_some_and(|state| state.accept_packet_number(pn, now)) {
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
                Frame::Ping if space != APP => self.on_client_probe(),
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
        let state = self.spaces.get_mut(space).filter(|_| ack_eliciting);
        if let Some(state) = state {
            state.owe_ack(pn, now, if space == APP { ACK_DELAY_MS } else { 0 });
        }
        self.last_activity_ms = self.now_ms;
        self.sent_since_receive = false;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/recv.rs"]
mod tests;
