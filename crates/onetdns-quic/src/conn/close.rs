use onetdns_tls::aead::TAG_LEN;
use onetdns_tls::TlsError;

use super::error::{QuicError, APPLICATION_ERROR};
use super::limits::{close_reason_room, MIN_INITIAL_DATAGRAM, PN_LEN};
use super::spaces::{APP, HANDSHAKE, INITIAL};
use super::{Connection, Role};
use crate::frame::{self, Frame};
use crate::packet::{self, ptype};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerClose {
    pub error_code: u64,
    pub frame_type: Option<u64>,
    pub reason: Vec<u8>,
}

/// RFC 9000: closing resends the close, draining sends nothing.
pub struct ClosePeriod {
    datagram: Option<Vec<u8>>,
    owed: bool,
    until_ms: u64,
    received: u64,
    received_bytes: u64,
    resent_bytes: u64,
}

impl ClosePeriod {
    /// RFC 9000: at powers of two, and at most three times the bytes received.
    pub fn answer(&mut self, len: usize) {
        let Some(datagram) = &self.datagram else {
            return;
        };
        self.received = self.received.saturating_add(1);
        self.received_bytes = self.received_bytes.saturating_add(len as u64);
        let resent = self.resent_bytes.saturating_add(datagram.len() as u64);
        if self.received.is_power_of_two() && resent <= self.received_bytes.saturating_mul(3) {
            self.resent_bytes = resent;
            self.owed = true;
        }
    }

    pub fn next_datagram(&mut self, out: &mut Vec<u8>) -> bool {
        out.clear();
        let owed = std::mem::take(&mut self.owed);
        if let (true, Some(datagram)) = (owed, &self.datagram) {
            out.extend_from_slice(datagram);
        }
        owed
    }

    pub fn until_ms(&self) -> u64 {
        self.until_ms
    }

    pub fn retained_bytes(&self) -> usize {
        self.datagram.as_ref().map_or(0, Vec::capacity)
    }
}

#[derive(Default)]
pub(super) enum Cause {
    #[default]
    Local,
    Peer(PeerClose),
    Reset,
    Idle,
}

#[derive(Default)]
pub(super) struct Closed {
    cause: Cause,
    period: Option<ClosePeriod>,
}

impl Closed {
    /// RFC 9000 drops the state without a close.
    pub(super) fn idle() -> Self {
        Self {
            cause: Cause::Idle,
            period: None,
        }
    }

    pub(super) fn period(&self) -> Option<&ClosePeriod> {
        self.period.as_ref()
    }

    pub(super) fn period_mut(&mut self) -> Option<&mut ClosePeriod> {
        self.period.as_mut()
    }

    pub(super) fn on_timeout(&mut self, now_ms: u64) {
        self.period = (self.period.take()).filter(|period| now_ms < period.until_ms);
    }

    pub(super) fn retained_bytes(&self) -> usize {
        let reason = match &self.cause {
            Cause::Peer(close) => close.reason.capacity(),
            Cause::Local | Cause::Reset | Cause::Idle => 0,
        };
        reason + self.period().map_or(0, ClosePeriod::retained_bytes)
    }
}

impl Connection {
    /// RFC 9000 hides the code and reason in the other copies.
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
        if let (Some(close), Some(closed)) = (close, &mut self.closed) {
            closed.cause = Cause::Peer(close);
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.is_some()
    }

    pub fn is_terminated(&self) -> bool {
        let closed = self.closed.as_ref();
        closed.is_some_and(|closed| closed.period.is_none())
    }

    pub fn take_close_period(&mut self) -> Option<ClosePeriod> {
        self.closed.as_mut()?.period.take()
    }

    /// In 1-RTT packets only; earlier ones carry APPLICATION_ERROR and no reason.
    pub fn close(&mut self, error_code: u64, reason: &str) {
        let application = Frame::ConnectionClose {
            error_code,
            frame_type: None,
            reason: self.close_reason(reason),
        };
        let concealed = Frame::ConnectionClose {
            error_code: APPLICATION_ERROR,
            frame_type: Some(0),
            reason: Vec::new(),
        };
        self.send_close(application, concealed);
    }

    /// Closes as a TLS rejection does, with certificate_unknown.
    pub fn reject_peer_certificate(&mut self, reason: &str) {
        let error = QuicError::Tls(TlsError::CertificateUnknown);
        self.close_on_error(error.transport_code(), reason);
    }

    /// Frame type 0, as RFC 9000 allows when it is unknown.
    pub(super) fn close_on_error(&mut self, error_code: u64, reason: impl std::fmt::Display) {
        let close = Frame::ConnectionClose {
            error_code,
            frame_type: Some(0),
            reason: self.close_reason(&reason.to_string()),
        };
        self.send_close(close.clone(), close);
    }

    fn close_reason(&self, reason: &str) -> Vec<u8> {
        let mut end = reason
            .len()
            .min(close_reason_room(self.retry_token().len()));
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        reason.as_bytes()[..end].to_vec()
    }

    /// RFC 9000: an immediate close ends every stream, so unsent output goes.
    fn send_close(&mut self, in_app: Frame, in_handshake: Frame) {
        if self.is_closed() {
            return;
        }
        let datagram = self.build_close_datagram(&in_app, &in_handshake);
        self.enter_close_period(Cause::Local, (!datagram.is_empty()).then_some(datagram));
    }

    /// RFC 9000 forbids sending in this period.
    pub(super) fn enter_draining(&mut self, cause: Cause) {
        self.enter_close_period(cause, None);
    }

    fn enter_close_period(&mut self, cause: Cause, datagram: Option<Vec<u8>>) {
        self.discard_unsent_frames();
        let period = ClosePeriod {
            owed: datagram.is_some(),
            datagram,
            until_ms: self.close_period_end(),
            received: 0,
            received_bytes: 0,
            resent_bytes: 0,
        };
        self.closed = Some(Box::new(Closed {
            cause,
            period: Some(period),
        }));
    }

    /// Three PTOs (RFC 9000), without the backoff, which could hold a slot for minutes.
    fn close_period_end(&self) -> u64 {
        self.now_ms
            .saturating_add(self.base_pto_ms().saturating_mul(3))
    }

    /// Padding goes inside the Initial: a 1-RTT packet reads to the datagram's end.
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

    fn build_close_packet(
        &mut self,
        space: usize,
        close: &Frame,
        pad_to: usize,
    ) -> Option<Vec<u8>> {
        let state = self.spaces.get(space)?;
        state.send_keys.as_ref()?;
        let pn = state.next_pn;
        if space == APP && !self.one_rtt_key_ready() {
            return None;
        }
        let header = match space {
            INITIAL => self.long_header(ptype::INITIAL),
            HANDSHAKE => self.long_header(ptype::HANDSHAKE),
            _ => self.one_rtt_header(),
        };
        let mut pkt = Vec::new();
        let packet = packet::begin(&mut pkt, &header, pn, PN_LEN)?;
        frame::encode(&mut pkt, close);
        if pkt.len() + TAG_LEN < pad_to {
            pkt.resize(pad_to - TAG_LEN, 0);
        }
        if space == APP {
            self.seal_one_rtt(&mut pkt, &packet);
        } else {
            self.spaces.get_mut(space)?.seal(&mut pkt, &packet);
        }
        Some(pkt)
    }

    pub fn peer_close(&self) -> Option<&PeerClose> {
        match &self.closed.as_ref()?.cause {
            Cause::Peer(close) => Some(close),
            Cause::Local | Cause::Reset | Cause::Idle => None,
        }
    }

    pub fn reset_received(&self) -> bool {
        let closed = self.closed.as_ref();
        closed.is_some_and(|closed| matches!(closed.cause, Cause::Reset))
    }

    pub fn close_detail(&self) -> Option<String> {
        Some(match &self.closed.as_ref()?.cause {
            Cause::Peer(close) => format!(
                "Peer closed the connection: code=0x{:x} frame={:?} reason={}",
                close.error_code,
                close.frame_type,
                String::from_utf8_lossy(&close.reason)
            ),
            Cause::Reset => "Peer sent a stateless reset".to_string(),
            Cause::Idle => "Connection timed out with no traffic".to_string(),
            Cause::Local => match self.diagnostic {
                Some(diagnostic) => diagnostic.to_string(),
                None => "Closed without a reason".to_string(),
            },
        })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/close.rs"]
mod tests;
