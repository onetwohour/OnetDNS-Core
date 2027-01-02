pub const NO_ERROR: u64 = 0x0;
pub const INTERNAL_ERROR: u64 = 0x1;
pub const PROTOCOL_ERROR: u64 = 0x2;
pub const REQUEST_CANCELLED: u64 = 0x3;
pub const EXCESSIVE_LOAD: u64 = 0x4;
pub const UNSPECIFIED_ERROR: u64 = 0x5;

/// A DNS message after its 2-byte length.
pub const fn stream_bytes(dns: u16) -> usize {
    2 + dns as usize
}

pub const MAX_STREAM_BYTES: usize = stream_bytes(u16::MAX);

/// RFC 9250 uses only bidirectional streams that the client opens.
pub const PEER_UNI_STREAMS: u64 = 0;

pub fn message(dns: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(dns.len()).ok().filter(|&len| len > 0)?;
    let mut message = Vec::with_capacity(stream_bytes(len));
    message.extend_from_slice(&len.to_be_bytes());
    message.extend_from_slice(dns);
    Some(message)
}

pub(crate) fn message_end(stream: &[u8]) -> Option<usize> {
    let len = stream.first_chunk()?;
    Some(stream_bytes(u16::from_be_bytes(*len)))
}
