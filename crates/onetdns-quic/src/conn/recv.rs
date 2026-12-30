//! Incoming datagrams: removing protection, rejecting replays, and handling each frame.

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
    /// Whether RFC 9000 lets a packet of this kind carry `frame`.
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
    /// When a connection error is returned, the connection is closed and its close is the next
    /// datagram out: RFC 9000 has connection errors reported with CONNECTION_CLOSE, so the caller
    /// still sends what next_datagram writes. A closed connection does not decrypt packets;
    /// during the closing period it only decides whether to resend the close datagram.
    ///
    /// Packets are decrypted where they lie, so `dg` is left changed.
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

    /// A datagram can carry several coalesced packets; each is processed by its consumed length.
    /// Once an earlier packet closes the connection, later packets' frames are not processed, since
    /// closing ends every stream; a later 1-RTT packet is read only for the close reason.
    ///
    /// The bytes are unauthenticated: lengths and IDs are all checked, and a packet that fails to
    /// decrypt is dropped silently, since an error would be a probing signal.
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
                // A server does not process 1-RTT packets before its handshake completes, as RFC
                // 9001 requires. Acknowledging one would let the client consider the handshake
                // confirmed and drop its Handshake keys; if the client's Finished were then lost,
                // it would never be resent, and the server would stall without completing and with
                // no PTO on its responses. The client resends dropped packets after confirmation.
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
                // An undecryptable packet is skipped by its length and the coalesced packets after
                // it are processed. A Handshake packet after one from the discarded Initial space
                // is common.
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
                    // RFC 9000 has a client discard a server Initial that carries a token.
                    if self.role == Role::Client && !lp.token.is_empty() {
                        continue;
                    }
                    // RFC 9000 sets the destination from the peer's first Initial only and drops
                    // later Initials with another source ID. Anyone who knows the destination ID
                    // can derive Initial keys, so switching on every Initial would let one forged
                    // packet redirect this side's traffic.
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

    /// Frames are handled as they are read, so a packet that turns out malformed has had the frames
    /// before the bad one handled when the connection closes over it.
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
            // Everything except ACK, PADDING and CONNECTION_CLOSE elicits an acknowledgment.
            // Ignoring a packet with only HANDSHAKE_DONE would leave the server's packet
            // unacknowledged forever and its PTO growing.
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
                    // This side issues only the handshake connection ID, and the peer sends every
                    // packet to it. Retiring sequence 0 names the destination of the packet
                    // carrying the request, a larger sequence was never issued, and a side that
                    // issued a zero-length ID cannot receive this frame. RFC 9000 allows
                    // PROTOCOL_VIOLATION for the first case and requires it for the other two.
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

/// Constant time, for reset tokens; a timing leak would reveal a token byte by byte.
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
