//! Transport error codes, the errors a connection returns, and the diagnostics it reports.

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
/// Replaces an application close carried in Initial or Handshake packets. Those can travel before
/// the peer is authenticated, so RFC 9000 has the application code and reason replaced by this code
/// and an empty reason.
pub(super) const APPLICATION_ERROR: u64 = 0xc;
/// TLS alerts are sent as this plus the alert code, as RFC 9001 specifies.
pub(super) const CRYPTO_ERROR: u64 = 0x100;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Only StreamClosed is limited to one stream; the connection stays usable. Each connection error
/// the peer causes has its own RFC 9000 transport error code.
pub enum QuicError {
    /// The error decides the TLS alert sent to the peer.
    Tls(TlsError),
    Frame,
    FrameEncoding,
    StreamState,
    FinalSize,
    CryptoBufferExceeded,
    FlowControl,
    StreamLimit,
    ConnectionIdLimit,
    /// More received packets failed authentication than the AEAD allows.
    AeadLimit,
    /// A layer above QUIC found a violation of its own protocol and closed the connection; the
    /// close frame carried this code and reason as an application close.
    Application {
        code: u64,
        reason: &'static str,
    },
    Closed,
    /// The peer refused the reply with STOP_SENDING, or this side already sent the end of the
    /// stream.
    StreamClosed,
    /// The peer announced shutdown, as after an HTTP/3 server's GOAWAY. The connection is still
    /// open, and replies to earlier requests can still arrive.
    GoingAway,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Why a connection failed; for logs only.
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
    /// TLS errors are sent as CRYPTO_ERROR plus the alert code, as RFC 9001 specifies. TLS errors
    /// without an alert, and Application, Closed, StreamClosed and GoingAway, which the receive
    /// path never produces, are sent as internal errors.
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
    /// This text goes to the peer as the CONNECTION_CLOSE reason.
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
    /// Keeps only the first; later ones are usually its fallout.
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
mod tests {
    use super::*;
    use crate::conn::testing::{client_cfg, server_cfg};
    use crate::params::TransportParams;

    #[test]
    /// Closing would give a probing signal.
    fn reports_long_packet_protection_drop_without_closing_connection() {
        let mut client = Connection::new_client(
            client_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            b"CLIENTID".to_vec(),
            TransportParams::server_defaults(),
        )
        .expect("client");
        let mut datagram = client.next_datagram().expect("initial datagram");
        *datagram.last_mut().expect("protected payload") ^= 1;

        let mut server = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );
        server.recv_datagram(&datagram).expect("silent packet drop");

        assert_eq!(
            server.take_diagnostic(),
            Some(QuicDiagnostic::LongPacketProtection)
        );
        assert_eq!(
            server.take_diagnostic(),
            None,
            "diagnostic is consumed once"
        );
        assert!(
            !server.is_closed(),
            "invalid packet must not close connection"
        );
    }

    #[test]
    fn reports_rejected_peer_transport_parameters() {
        let mut server = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );

        assert!(server.decode_peer_transport_params(&[0x01]).is_none());
        assert_eq!(
            server.take_diagnostic(),
            Some(QuicDiagnostic::TransportParameters)
        );
        assert_eq!(
            server.take_diagnostic(),
            None,
            "diagnostic is consumed once"
        );
    }
}
