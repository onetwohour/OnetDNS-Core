//! HTTP/3, only as much as DoH3 needs: one DNS message per request. Requests and responses use
//! bidirectional streams; settings use a unidirectional one.

mod client;
mod control;
mod frames;
mod message;
mod server;
#[cfg(test)]
mod testing;

pub use client::H3Client;
pub use control::SETTINGS_MAX_FIELD_SECTION_SIZE;
pub use frames::{encode_frame, parse_frames, FRAME_DATA, FRAME_HEADERS, FRAME_SETTINGS};
pub use message::{H3DnsRequest, H3Response};
pub use server::H3Connection;

use std::collections::HashMap;

use crate::conn::{Connection, QuicError};

const MAX_H3_STREAMS: usize = 128;
const MAX_H3_STREAM_BUFFER: usize = 128 * 1024;
/// RFC 9114's code for a request the server refused before processing it.
const H3_REQUEST_REJECTED: u64 = 0x010b;
/// RFC 9114's code for a request or response abandoned after processing began.
const H3_REQUEST_CANCELLED: u64 = 0x010c;
/// Per-stream caps alone could be bypassed by opening many streams.
const MAX_H3_CONNECTION_BUFFER: usize = 1024 * 1024;

/// Reasons for closing the connection, each sent with its RFC 9114 or RFC 9204 error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H3Error {
    NoError,
    GeneralProtocol,
    Internal,
    StreamCreation,
    ClosedCriticalStream,
    FrameUnexpected,
    FrameError,
    ExcessiveLoad,
    IdError,
    SettingsError,
    MissingSettings,
    Message,
    DecompressionFailed,
    EncoderStream,
    DecoderStream,
}

impl H3Error {
    pub fn code(self) -> u64 {
        match self {
            Self::NoError => 0x0100,
            Self::GeneralProtocol => 0x0101,
            Self::Internal => 0x0102,
            Self::StreamCreation => 0x0103,
            Self::ClosedCriticalStream => 0x0104,
            Self::FrameUnexpected => 0x0105,
            Self::FrameError => 0x0106,
            Self::ExcessiveLoad => 0x0107,
            Self::IdError => 0x0108,
            Self::SettingsError => 0x0109,
            Self::MissingSettings => 0x010a,
            Self::Message => 0x010e,
            Self::DecompressionFailed => 0x0200,
            Self::EncoderStream => 0x0201,
            Self::DecoderStream => 0x0202,
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::NoError => "",
            Self::GeneralProtocol => "HTTP/3 protocol violation",
            Self::Internal => "HTTP/3 internal error",
            Self::StreamCreation => "HTTP/3 stream not allowed",
            Self::ClosedCriticalStream => "HTTP/3 critical stream closed",
            Self::FrameUnexpected => "Unexpected HTTP/3 frame",
            Self::FrameError => "Malformed HTTP/3 frame",
            Self::ExcessiveLoad => "HTTP/3 resource limit exceeded",
            Self::IdError => "Invalid HTTP/3 stream or push ID",
            Self::SettingsError => "Invalid HTTP/3 SETTINGS",
            Self::MissingSettings => "HTTP/3 control stream did not start with SETTINGS",
            Self::Message => "Malformed HTTP/3 message",
            Self::DecompressionFailed => "QPACK field section could not be decoded",
            Self::EncoderStream => "Invalid QPACK encoder instruction",
            Self::DecoderStream => "Invalid QPACK decoder instruction",
        }
    }
}

impl From<H3Error> for QuicError {
    fn from(error: H3Error) -> Self {
        QuicError::Application {
            code: error.code(),
            reason: error.reason(),
        }
    }
}

fn close_with(conn: &mut Connection, error: H3Error) -> QuicError {
    conn.close(error.code(), error.reason());
    error.into()
}

/// A full send buffer means the peer kept sending requests without reading replies, so it is
/// H3_EXCESSIVE_LOAD. An already closed connection keeps its first reason.
fn close_on_stream_error(conn: &mut Connection, error: QuicError) -> QuicError {
    let error = match error {
        QuicError::Application { .. } => error,
        QuicError::FlowControl => H3Error::ExcessiveLoad.into(),
        _ => H3Error::Internal.into(),
    };
    if let QuicError::Application { code, reason } = &error {
        conn.close(*code, reason);
    }
    error
}

fn fits_connection_buffer(buffered: usize, incoming: usize) -> bool {
    buffered
        .checked_add(incoming)
        .is_some_and(|total| total <= MAX_H3_CONNECTION_BUFFER)
}

/// `HashMap::capacity` is below the real bucket count, so this estimates on the high side.
fn hash_map_retained_bytes<K, V>(map: &HashMap<K, V>) -> usize {
    if map.capacity() == 0 {
        return 0;
    }
    map.capacity()
        .saturating_mul(std::mem::size_of::<(K, V)>().saturating_add(1))
        .saturating_mul(2)
        .saturating_add(64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h3::testing::{h3_pair, pump_h3};

    #[test]
    fn h3_application_buffers_are_connection_bounded() {
        assert!(fits_connection_buffer(MAX_H3_CONNECTION_BUFFER - 1, 1));
        assert!(!fits_connection_buffer(MAX_H3_CONNECTION_BUFFER, 1));
        assert!(!fits_connection_buffer(usize::MAX, 1));
    }

    #[test]
    /// HTTP/3 errors keep their code, a full send buffer is H3_EXCESSIVE_LOAD, and anything else is
    /// internal.
    fn stream_processing_failures_close_with_matching_codes() {
        for (error, expected) in [
            (QuicError::FlowControl, H3Error::ExcessiveLoad),
            (QuicError::StreamLimit, H3Error::Internal),
            (H3Error::FrameError.into(), H3Error::FrameError),
        ] {
            let (mut client, mut server) = h3_pair();
            pump_h3(&mut client, &mut server);
            assert_eq!(
                close_on_stream_error(server.conn_mut(), error),
                expected.into()
            );
            while let Some(dg) = server.next_datagram() {
                client.conn_mut().recv_datagram(&dg).unwrap();
            }
            assert_eq!(
                client.conn_mut().peer_close().map(|close| close.error_code),
                Some(expected.code())
            );
        }
    }
}
