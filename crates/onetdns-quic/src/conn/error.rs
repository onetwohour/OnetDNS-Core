use onetdns_tls::TlsError;

use super::Connection;

const INTERNAL_ERROR: u64 = 0x1;
const FLOW_CONTROL_ERROR: u64 = 0x3;
const STREAM_LIMIT_ERROR: u64 = 0x4;
pub(super) const STREAM_STATE_ERROR: u64 = 0x5;
pub(super) const FINAL_SIZE_ERROR: u64 = 0x6;
pub(super) const FRAME_ENCODING_ERROR: u64 = 0x7;
pub(super) const TRANSPORT_PARAMETER_ERROR: u64 = 0x8;
pub(super) const CONNECTION_ID_LIMIT_ERROR: u64 = 0x9;
pub(super) const PROTOCOL_VIOLATION: u64 = 0xa;
pub(super) const CRYPTO_BUFFER_EXCEEDED: u64 = 0xd;
const AEAD_LIMIT_REACHED: u64 = 0xf;
/// RFC 9000: in place of an application close before the handshake is confirmed.
pub(super) const APPLICATION_ERROR: u64 = 0xc;
/// RFC 9001: plus the alert code.
pub(super) const CRYPTO_ERROR: u64 = 0x100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicError {
    Tls(TlsError),
    Frame,
    FrameEncoding,
    StreamState,
    FinalSize,
    CryptoBufferExceeded,
    FlowControl,
    StreamLimit,
    ConnectionIdLimit,
    AeadLimit,
    Application { code: u64, reason: &'static str },
    Closed,
    StreamClosed,
    GoingAway,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicDiagnostic {
    LongPacketProtection,
    TransportParameters,
}

impl QuicDiagnostic {
    pub const fn stage(self) -> &'static str {
        match self {
            Self::LongPacketProtection => "long_packet_protection",
            Self::TransportParameters => "transport_parameters",
        }
    }
}

impl std::fmt::Display for QuicDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::LongPacketProtection => {
                "Could not verify header protection or authentication of a QUIC long-header packet"
            }
            Self::TransportParameters => "Peer QUIC transport parameters are invalid",
        })
    }
}

impl QuicError {
    pub(super) fn transport_code(&self) -> u64 {
        match self {
            QuicError::Tls(error) => error
                .alert()
                .map_or(INTERNAL_ERROR, |alert| CRYPTO_ERROR + u64::from(alert)),
            QuicError::Frame => PROTOCOL_VIOLATION,
            QuicError::FrameEncoding => FRAME_ENCODING_ERROR,
            QuicError::StreamState => STREAM_STATE_ERROR,
            QuicError::FinalSize => FINAL_SIZE_ERROR,
            QuicError::CryptoBufferExceeded => CRYPTO_BUFFER_EXCEEDED,
            QuicError::FlowControl => FLOW_CONTROL_ERROR,
            QuicError::StreamLimit => STREAM_LIMIT_ERROR,
            QuicError::ConnectionIdLimit => CONNECTION_ID_LIMIT_ERROR,
            QuicError::AeadLimit => AEAD_LIMIT_REACHED,
            QuicError::Application { .. }
            | QuicError::Closed
            | QuicError::StreamClosed
            | QuicError::GoingAway => INTERNAL_ERROR,
        }
    }
}

impl std::fmt::Display for QuicError {
    /// The peer reads this as the CONNECTION_CLOSE reason.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = match self {
            QuicError::Tls(error) => return write!(f, "TLS handshake failed: {error}"),
            QuicError::Application { code, reason } => {
                return write!(f, "Application protocol error 0x{code:x}: {reason}")
            }
            QuicError::Frame => "QUIC protocol violation",
            QuicError::FrameEncoding => "Malformed QUIC frame",
            QuicError::StreamState => "Frame not allowed in the stream's state",
            QuicError::FinalSize => "QUIC stream final size violation",
            QuicError::CryptoBufferExceeded => "Too much out-of-order handshake data",
            QuicError::FlowControl => "Flow control violation",
            QuicError::StreamLimit => "QUIC stream limit exceeded",
            QuicError::ConnectionIdLimit => "QUIC connection ID limit exceeded",
            QuicError::AeadLimit => "Too many QUIC packets failed authentication",
            QuicError::Closed => "Connection closed",
            QuicError::StreamClosed => "Stream no longer accepts data",
            QuicError::GoingAway => "Peer is shutting the connection down",
        };
        f.write_str(reason)
    }
}

impl Connection {
    pub(super) fn note_diagnostic(&mut self, diagnostic: QuicDiagnostic) {
        if self.diagnostic.is_none() {
            self.diagnostic = Some(diagnostic);
        }
    }

    pub fn take_diagnostic(&mut self) -> Option<QuicDiagnostic> {
        self.diagnostic.take()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/error.rs"]
mod tests;
