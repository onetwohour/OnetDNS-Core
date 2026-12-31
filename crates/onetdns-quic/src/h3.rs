mod client;
mod control;
mod frames;
mod message;
mod server;
#[cfg(test)]
#[path = "../tests/unit/h3/testing.rs"]
mod testing;

pub use client::H3Client;
pub use frames::{encode_frame, FRAME_DATA, FRAME_HEADERS, FRAME_SETTINGS};
pub use message::encode_response;
pub use server::{H3Connection, H3Request};

use crate::conn::{Connection, QuicError};

/// RFC 9114.
const H3_NO_ERROR: u64 = 0x0100;
/// RFC 9114.
const H3_REQUEST_REJECTED: u64 = 0x010b;
/// RFC 9114.
pub const H3_REQUEST_CANCELLED: u64 = 0x010c;
/// RFC 9114: a control stream and two QPACK streams.
pub const PEER_UNI_STREAMS: u64 = 3;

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
            Self::NoError => H3_NO_ERROR,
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

fn close_on_stream_error(conn: &mut Connection, error: QuicError) -> QuicError {
    let error = match error {
        QuicError::Application { .. } => error,
        _ => H3Error::Internal.into(),
    };
    if let QuicError::Application { code, reason } = &error {
        conn.close(*code, reason);
    }
    error
}

#[cfg(test)]
#[path = "../tests/unit/h3.rs"]
mod tests;
