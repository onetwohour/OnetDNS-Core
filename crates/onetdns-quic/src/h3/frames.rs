use super::H3Error;
use crate::varint;

pub const FRAME_DATA: u64 = 0x00;
pub const FRAME_HEADERS: u64 = 0x01;
pub const FRAME_SETTINGS: u64 = 0x04;
pub(super) const FRAME_CANCEL_PUSH: u64 = 0x03;
pub(super) const FRAME_PUSH_PROMISE: u64 = 0x05;
pub(super) const FRAME_GOAWAY: u64 = 0x07;
pub(super) const FRAME_MAX_PUSH_ID: u64 = 0x0d;

/// RFC 9114.
pub(super) fn is_reserved_http2_frame(frame_type: u64) -> bool {
    matches!(frame_type, 0x02 | 0x06 | 0x08 | 0x09)
}

/// RFC 9114: H3_FRAME_ERROR for a frame longer or shorter than its fields.
pub(super) fn single_varint(payload: &[u8]) -> Result<u64, H3Error> {
    match varint::read(payload) {
        Some((value, used)) if used == payload.len() => Ok(value),
        _ => Err(H3Error::FrameError),
    }
}

pub fn encode_frame(out: &mut Vec<u8>, ftype: u64, payload: &[u8]) {
    varint::write(out, ftype);
    varint::write(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

pub(super) fn frame_header_len(frame_type: u64, payload_len: usize) -> usize {
    varint::len(frame_type) + varint::len(payload_len as u64)
}

pub(super) fn frame_header(buf: &[u8]) -> Option<(u64, u64, usize)> {
    let (frame_type, type_len) = varint::read(buf)?;
    let (len, len_len) = varint::read(buf.get(type_len..)?)?;
    Some((frame_type, len, type_len + len_len))
}

#[cfg(test)]
#[path = "../../tests/unit/h3/frames.rs"]
mod tests;
