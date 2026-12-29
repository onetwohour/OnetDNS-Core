//! Closing: CONNECTION_CLOSE in each space with keys, then the closing or draining period.

use onetdns_tls::aead::TAG_LEN;
use onetdns_tls::TlsError;

use super::error::{QuicError, APPLICATION_ERROR};
use super::limits::{
    MAX_DATAGRAM, MAX_LONG_HEADER_OVERHEAD, MAX_SHORT_HEADER_OVERHEAD, MIN_INITIAL_DATAGRAM, PN_LEN,
};
use super::{Connection, Role, APP, HANDSHAKE, INITIAL};
use crate::frame::{self, Frame};
use crate::packet::{self, ptype, MAX_RETRY_TOKEN};

/// Frame type, error code, offending frame type, and reason length.
const MAX_CLOSE_FRAME_OVERHEAD: usize = 1 + 8 + 8 + 2;

/// Before the handshake is confirmed, a close datagram carries a close frame in each of an Initial,
/// a Handshake, and a 1-RTT packet. This keeps it within MAX_DATAGRAM even with the longest Retry
/// token in the Initial.
const MAX_CLOSE_REASON: usize = (MAX_DATAGRAM
    - (MAX_LONG_HEADER_OVERHEAD + 2 + MAX_RETRY_TOKEN)
    - MAX_LONG_HEADER_OVERHEAD
    - MAX_SHORT_HEADER_OVERHEAD)
    / 3
    - MAX_CLOSE_FRAME_OVERHEAD;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerClose {
    pub error_code: u64,
    pub frame_type: Option<u64>,
    pub reason: Vec<u8>,
}

/// The closing or draining period of RFC 9000, before the state is dropped. Closing when this side
/// closed: the close frame may have been lost, so late packets get the same close datagram again.
/// Draining when the peer closed: nothing is sent. Either way the connection stays for the period
/// so late packets cannot start a new connection or draw a wrong reply. Keys and buffers are not
/// needed meanwhile, so only this state need stay.
pub struct ClosePeriod {
    /// The close datagram to resend while closing; None while draining.
    datagram: Option<Vec<u8>>,
    pub(super) until_ms: u64,
    received: u64,
    received_bytes: u64,
    resent_bytes: u64,
}

impl ClosePeriod {
    /// Resends the close datagram only when the received count is a power of two, as RFC 9000
    /// suggests, so replies thin out. Packets are answered without decryption, so resent bytes are
    /// capped at three times the bytes received in the period, the limit RFC 9000 sets for a
    /// closing state without keys; otherwise a spoofed source could use it as an amplifier.
    ///
    /// `len` is the received datagram's size. None while draining, or when this one gets no reply.
    pub fn answer(&mut self, len: usize) -> Option<&[u8]> {
        let datagram = self.datagram.as_deref()?;
        self.received = self.received.saturating_add(1);
        self.received_bytes = self.received_bytes.saturating_add(len as u64);
        let resent = self.resent_bytes.saturating_add(datagram.len() as u64);
        if !self.received.is_power_of_two() || resent > self.received_bytes.saturating_mul(3) {
            return None;
        }
        self.resent_bytes = resent;
        Some(datagram)
    }

    pub fn is_over(&self, now_ms: u64) -> bool {
        now_ms >= self.until_ms
    }

    pub fn retained_bytes(&self) -> usize {
        self.datagram.as_ref().map_or(0, Vec::capacity)
    }
}

impl Connection {
    pub(super) fn answer_while_closing(&mut self, len: usize) {
        if let Some(period) = &mut self.close_period {
            self.close_owed |= period.answer(len).is_some();
        }
    }

    /// Writes the close datagram into `out` when it is owed.
    pub(super) fn write_owed_close(&mut self, out: &mut Vec<u8>) -> bool {
        let owed = std::mem::take(&mut self.close_owed);
        match &self.close_period {
            Some(ClosePeriod {
                datagram: Some(datagram),
                ..
            }) if owed => {
                out.extend_from_slice(datagram);
                true
            }
            _ => false,
        }
    }

    /// Before the handshake is confirmed, the closing side does not know which keys this side has
    /// and puts the same close in every space. RFC 9000 hides the application code and reason in
    /// the Initial and Handshake copies, so the real reason is only in the 1-RTT copy. The
    /// connection is already closed, so the packet's other frames are ignored.
    ///
    /// `rest` is the bytes after the packet that carried the close.
    pub(super) fn take_one_rtt_close(&mut self, rest: &mut [u8]) {
        let mut pos = 0;
        loop {
            let Some(&first) = rest.get(pos) else {
                return;
            };
            if first & 0x80 == 0 {
                if first & 0x40 == 0 {
                    return;
                }
                break;
            }
            let Some(len) = packet::long_packet_len(&rest[pos..]) else {
                return;
            };
            pos += len;
        }
        let Ok(Some((packet, _))) = self.unprotect_one_rtt(&mut rest[pos..]) else {
            return;
        };
        let close = frame::frames(packet.payload)
            .map_while(|f| f)
            .find_map(|f| match f {
                Frame::ConnectionClose {
                    error_code,
                    frame_type,
                    reason,
                } => Some(PeerClose {
                    error_code,
                    frame_type,
                    reason,
                }),
                _ => None,
            });
        if close.is_some() {
            self.peer_close = close;
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Even after closing, the connection must receive late packets during the closing or draining
    /// period, which on_timeout ends. A caller closing the socket as well may drop it without
    /// waiting, as RFC 9000 allows, since late packets then have nowhere to arrive.
    pub fn is_terminated(&self) -> bool {
        self.closed && self.close_period.is_none()
    }

    /// Detaches only what the closing or draining period needs: resending the close to late packets
    /// and keeping the end time, which needs no keys or buffers. Lets a holder of many connections
    /// drop a closed one and keep only this during the period, once next_datagram has written the
    /// close.
    ///
    /// None for an open connection or when the period has ended or was taken.
    pub fn take_close_period(&mut self) -> Option<ClosePeriod> {
        if !self.closed {
            return None;
        }
        self.close_period.take()
    }

    /// Closes first and tells the peer why; dropping state without a word would leave the peer
    /// waiting until its idle deadline. Sent as an application close with no frame type, so the
    /// application defines `error_code`; DoQ uses RFC 9250 values. `reason` may be empty.
    ///
    /// The code and reason go only in 1-RTT packets. Before the handshake is confirmed, the copies
    /// in Initial and Handshake packets carry APPLICATION_ERROR and an empty reason.
    pub fn close(&mut self, error_code: u64, reason: &str) {
        let application = Frame::ConnectionClose {
            error_code,
            frame_type: None,
            reason: close_reason(reason),
        };
        let concealed = Frame::ConnectionClose {
            error_code: APPLICATION_ERROR,
            frame_type: Some(0),
            reason: Vec::new(),
        };
        self.send_close(application, concealed);
    }

    /// For policy outside TLS validation, such as revocation checks. Closes like a TLS rejection:
    /// the certificate_unknown alert as CRYPTO_ERROR.
    pub fn reject_peer_certificate(&mut self, reason: &str) {
        let error = QuicError::Tls(TlsError::CertificateUnknown);
        self.close_on_error(error.transport_code(), reason);
    }

    /// The offending frame type is not tracked, so it sends 0, as RFC 9000 allows when it is
    /// unknown.
    pub(super) fn close_on_error(&mut self, error_code: u64, reason: impl std::fmt::Display) {
        if self.closed {
            return;
        }
        let close = Frame::ConnectionClose {
            error_code,
            frame_type: Some(0),
            reason: close_reason(&reason.to_string()),
        };
        self.send_close(close.clone(), close);
    }

    /// The close datagram is the next one out; output not yet sent is dropped, since an immediate
    /// close under RFC 9000 ends every stream. With no send keys at all there is no way to tell the
    /// peer, so the period starts with nothing to resend.
    ///
    /// `in_app` goes in 1-RTT packets, `in_handshake` in Initial and Handshake packets.
    fn send_close(&mut self, in_app: Frame, in_handshake: Frame) {
        if self.closed {
            return;
        }
        let datagram = self.build_close_datagram(&in_app, &in_handshake);
        self.discard_unsent_frames();
        self.enter_close_period((!datagram.is_empty()).then_some(datagram));
    }

    /// After the peer closed or a stateless reset. RFC 9000 forbids sending anything in this
    /// period, so queued output is dropped.
    pub(super) fn enter_draining(&mut self) {
        self.discard_unsent_frames();
        self.enter_close_period(None);
    }

    fn enter_close_period(&mut self, datagram: Option<Vec<u8>>) {
        self.closed = true;
        self.close_owed = datagram.is_some();
        self.close_period = Some(ClosePeriod {
            datagram,
            until_ms: self.close_period_end(),
            received: 0,
            received_bytes: 0,
            resent_bytes: 0,
        });
    }

    /// Three PTOs, as RFC 9000 suggests, measured without the exponential backoff: with it, a
    /// connection that failed repeatedly would hold a listener slot for minutes after closing.
    fn close_period_end(&self) -> u64 {
        self.now_ms
            .saturating_add(self.base_pto_ms().saturating_mul(3))
    }

    /// Before confirmation this side cannot know which keys the peer has, so one close goes in each
    /// space with send keys; after it, RFC 9000 has it only in 1-RTT. The same bytes are resent
    /// during the closing period, so no ACK frame goes in. A client must pad a datagram carrying an
    /// Initial, but a trailing 1-RTT packet reads to the datagram's end, so the padding goes inside
    /// the Initial packet.
    fn build_close_datagram(&mut self, in_app: &Frame, in_handshake: &Frame) -> Vec<u8> {
        let spaces: &[usize] = if self.handshake_confirmed {
            &[APP]
        } else {
            &[HANDSHAKE, APP]
        };
        let mut tail = Vec::new();
        for &space in spaces {
            let close = if space == APP { in_app } else { in_handshake };
            if let Some(packet) = self.build_close_packet(space, close, 0) {
                tail.extend_from_slice(&packet);
            }
        }
        if self.handshake_confirmed {
            return tail;
        }
        let pad_to = if self.role == Role::Client {
            MIN_INITIAL_DATAGRAM.saturating_sub(tail.len())
        } else {
            0
        };
        let Some(mut datagram) = self.build_close_packet(INITIAL, in_handshake, pad_to) else {
            return tail;
        };
        datagram.extend_from_slice(&tail);
        datagram
    }

    /// None without send keys, or with a 1-RTT key that may seal no more packets. `pad_to` pads the
    /// packet with PADDING frames to that size.
    fn build_close_packet(
        &mut self,
        space: usize,
        close: &Frame,
        pad_to: usize,
    ) -> Option<Vec<u8>> {
        self.spaces[space].send_keys.as_ref()?;
        if space == APP && !self.one_rtt_key_ready() {
            return None;
        }
        let header = match space {
            INITIAL => self.long_header(ptype::INITIAL),
            HANDSHAKE => self.long_header(ptype::HANDSHAKE),
            _ => self.one_rtt_header(),
        };
        let mut pkt = Vec::new();
        let packet = packet::begin(&mut pkt, &header, self.spaces[space].next_pn, PN_LEN)?;
        frame::encode(&mut pkt, close);
        if pkt.len() + TAG_LEN < pad_to {
            pkt.resize(pad_to - TAG_LEN, 0);
        }
        if space == APP {
            self.seal_one_rtt(&mut pkt, &packet);
        } else {
            let keys = self.spaces[space].send_keys.as_ref()?;
            packet::seal(keys, &mut pkt, &packet);
            self.spaces[space].next_pn += 1;
        }
        Some(pkt)
    }

    pub fn peer_close(&self) -> Option<&PeerClose> {
        self.peer_close.as_ref()
    }

    /// A closed state comes not only from the peer's CONNECTION_CLOSE but also from a stateless
    /// reset, the idle deadline, or rejected peer transport parameters; without telling them apart,
    /// diagnostics would always blame the peer.
    ///
    /// None while open.
    pub fn close_detail(&self) -> Option<String> {
        if !self.closed {
            return None;
        }
        if let Some(close) = &self.peer_close {
            return Some(format!(
                "Peer closed the connection: code=0x{:x} frame={:?} reason={}",
                close.error_code,
                close.frame_type,
                String::from_utf8_lossy(&close.reason)
            ));
        }
        if self.reset_received {
            return Some("Peer sent a stateless reset".to_string());
        }
        if self.idle_timed_out {
            return Some("Connection timed out with no traffic".to_string());
        }
        if let Some(diagnostic) = self.diagnostic {
            return Some(diagnostic.to_string());
        }
        Some("Closed without a reason".to_string())
    }
}

/// Truncated to MAX_CLOSE_REASON bytes, never inside a UTF-8 character.
fn close_reason(reason: &str) -> Vec<u8> {
    let mut end = reason.len().min(MAX_CLOSE_REASON);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason.as_bytes()[..end].to_vec()
}

#[cfg(test)]
mod tests;
