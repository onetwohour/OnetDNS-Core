//! Incoming datagrams: removing protection, rejecting replays, and handling each frame.

use onetdns_tls::engine::ServerHandshake;

use super::close::PeerClose;
use super::error::{QuicDiagnostic, QuicError};
use super::{Connection, Role, APP, HANDSHAKE, INITIAL};
use crate::frame::{self, Frame};
use crate::packet::{self, ptype};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PacketKind {
    Initial,
    Handshake,
    ZeroRtt,
    OneRtt,
}

impl Connection {
    /// When a connection error is returned, the connection is closed and its close is the next
    /// datagram out: RFC 9000 has connection errors reported with CONNECTION_CLOSE, so the caller
    /// still sends what next_datagram writes. A closed connection does not decrypt packets;
    /// during the closing period it only decides whether to resend the close datagram.
    ///
    /// Packets are decrypted where they lie, so `dg` is left changed.
    pub fn recv_datagram(&mut self, dg: &mut [u8]) -> Result<(), QuicError> {
        if self.closed {
            self.answer_while_closing(dg.len());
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
        if let Some(token) = self.peer_reset_token {
            if len >= 16 && ct_eq(&dg[len - 16..], &token) {
                self.reset_received = true;
                self.enter_draining();
                return Ok(());
            }
        }
        let mut pos = 0usize;
        while pos < len && !self.closed {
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

                if self.role == Role::Server && space == INITIAL && self.cfg_server.is_some() {
                    if let Some(dcid) = long_header_dcid(rest) {
                        self.initial_dcid = dcid.clone();
                        self.install_initial_keys(&dcid);
                        if let Some(cfg) = self.cfg_server.take() {
                            let mut tp = self.base_tp.clone();
                            if tp.original_destination_connection_id.is_none() {
                                tp.original_destination_connection_id = Some(dcid);
                            }
                            tp.initial_source_connection_id = Some(self.local_cid.clone());
                            self.tls_server = Some(ServerHandshake::new(cfg, tp.encode()));
                        }
                    }
                }
                let keys = if ptype_val == ptype::ZERO_RTT {
                    self.early_recv_keys.as_ref()
                } else {
                    self.spaces[space].recv_keys.as_ref()
                };
                let Some(keys) = keys else {
                    pos += packet_len;
                    continue;
                };
                let largest = self.spaces[space].largest_recv.unwrap_or(0);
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
                    match &self.peer_initial_scid {
                        None => {
                            self.remote_cid = lp.scid.to_vec();
                            self.peer_initial_scid = Some(lp.scid.to_vec());
                        }
                        Some(first) if *first != lp.scid => continue,
                        Some(_) => {}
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
        if self.closed && pos < len {
            self.take_one_rtt_close(&mut dg[pos..]);
        }
        self.discard_finished_spaces();
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn process_packet(
        &mut self,
        space: usize,
        pn: u64,
        payload: &[u8],
    ) -> Result<(), QuicError> {
        let kind = match space {
            INITIAL => PacketKind::Initial,
            HANDSHAKE => PacketKind::Handshake,
            _ => PacketKind::OneRtt,
        };
        self.process_packet_kind(space, pn, payload, kind)
    }

    /// Frames are handled as they are read, so a packet that turns out malformed has had the frames
    /// before the bad one handled when the connection closes over it.
    #[expect(clippy::too_many_lines)]
    pub(super) fn process_packet_kind(
        &mut self,
        space: usize,
        pn: u64,
        payload: &[u8],
        kind: PacketKind,
    ) -> Result<(), QuicError> {
        if !self.spaces[space].accept_packet_number(pn) {
            return Ok(());
        }
        // RFC 9000 makes a packet without frames a protocol violation.
        if payload.is_empty() {
            return Err(QuicError::Frame);
        }
        let mut ack_eliciting = false;
        for f in frame::frames(payload) {
            match f.ok_or(QuicError::FrameEncoding)? {
                Frame::Padding(_) => {}
                Frame::Ack {
                    largest,
                    delay,
                    first_range,
                    ranges,
                } => {
                    if kind == PacketKind::ZeroRtt {
                        return Err(QuicError::Frame);
                    }
                    self.on_ack(space, largest, delay, first_range, &ranges)?;
                }
                Frame::Ping => ack_eliciting = true,
                Frame::Crypto { offset, data } => {
                    if kind == PacketKind::ZeroRtt {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
                    self.on_crypto(space, offset, data)?;
                }
                Frame::Stream {
                    id,
                    offset,
                    fin,
                    data,
                } => {
                    if matches!(kind, PacketKind::Initial | PacketKind::Handshake) {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
                    self.on_stream(id, offset, fin, data)?;
                }
                Frame::ResetStream {
                    id,
                    error_code,
                    final_size,
                } => {
                    if matches!(kind, PacketKind::Initial | PacketKind::Handshake) {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
                    self.on_reset_stream(id, error_code, final_size)?;
                }
                Frame::StopSending { id, error_code } => {
                    if matches!(kind, PacketKind::Initial | PacketKind::Handshake) {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
                    self.on_stop_sending(id, error_code)?;
                }
                Frame::HandshakeDone => {
                    if kind != PacketKind::OneRtt || self.role != Role::Client {
                        return Err(QuicError::Frame);
                    }
                    // Everything except ACK, PADDING and CONNECTION_CLOSE elicits an
                    // acknowledgment. Ignoring a packet with only this frame would leave the
                    // server's packet unacknowledged forever and its PTO growing.
                    ack_eliciting = true;
                    self.handshake_confirmed = true;
                }
                Frame::ConnectionClose {
                    error_code,
                    frame_type,
                    reason,
                } => {
                    // An application close belongs only in the application space; RFC 9000 makes
                    // one in an Initial or Handshake packet a protocol violation.
                    if frame_type.is_none()
                        && matches!(kind, PacketKind::Initial | PacketKind::Handshake)
                    {
                        return Err(QuicError::Frame);
                    }
                    self.peer_close = Some(PeerClose {
                        error_code,
                        frame_type,
                        reason,
                    });
                    self.enter_draining();
                    break;
                }
                Frame::PathChallenge(data) => {
                    if matches!(kind, PacketKind::Initial | PacketKind::Handshake) {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
                    self.queue_superseding(Frame::PathResponse(data));
                }
                Frame::PathResponse(data) => {
                    if kind != PacketKind::OneRtt {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
                    if self.path_challenge_pending == Some(data) {
                        self.path_validated = true;
                        self.path_challenge_pending = None;
                    }
                }
                Frame::MaxData(max) => {
                    if matches!(kind, PacketKind::Initial | PacketKind::Handshake) {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
                    self.peer_max_data = self.peer_max_data.max(max);
                }
                Frame::MaxStreamData { id, max } => {
                    if matches!(kind, PacketKind::Initial | PacketKind::Handshake) {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
                    self.on_max_stream_data(id, max)?;
                }
                Frame::MaxStreams { uni, max } => {
                    if matches!(kind, PacketKind::Initial | PacketKind::Handshake) {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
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
                Frame::StreamDataBlocked { id, .. } => {
                    if matches!(kind, PacketKind::Initial | PacketKind::Handshake) {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
                    if !self.recv_stream_closed(id) {
                        self.recv_stream_properties(id)?;
                    }
                }
                Frame::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    cid,
                    reset_token,
                } => {
                    if matches!(kind, PacketKind::Initial | PacketKind::Handshake) {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
                    self.on_new_connection_id(sequence, retire_prior_to, cid, reset_token)?;
                }
                Frame::RetireConnectionId(_) => {
                    // This side issues only the handshake connection ID, and the peer sends every
                    // packet to it. Retiring sequence 0 names the destination of the packet
                    // carrying the request, a larger sequence was never issued, and a side that
                    // issued a zero-length ID cannot receive this frame. RFC 9000 allows
                    // PROTOCOL_VIOLATION for the first case and requires it for the other two.
                    return Err(QuicError::Frame);
                }
                Frame::Other(frame_type) => {
                    if matches!(kind, PacketKind::Initial | PacketKind::Handshake) {
                        return Err(QuicError::Frame);
                    }
                    if frame_type == frame::ftype::NEW_TOKEN
                        && (kind != PacketKind::OneRtt || self.role != Role::Client)
                    {
                        return Err(QuicError::Frame);
                    }
                    ack_eliciting = true;
                }
            }
        }
        if ack_eliciting {
            self.spaces[space].ack_pending = true;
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

fn long_header_dcid(pkt: &[u8]) -> Option<Vec<u8>> {
    let dcid_len = *pkt.get(5)? as usize;
    pkt.get(6..6 + dcid_len).map(|s| s.to_vec())
}

#[cfg(test)]
mod tests;
