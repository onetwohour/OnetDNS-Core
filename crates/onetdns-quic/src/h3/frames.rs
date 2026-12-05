//! HTTP/3 frames (RFC 9114): their types and their layout on a stream.

use super::H3Error;
use crate::varint;

pub const FRAME_DATA: u64 = 0x00;
pub const FRAME_HEADERS: u64 = 0x01;
/// Must be the first frame on the control stream.
pub const FRAME_SETTINGS: u64 = 0x04;
pub(super) const FRAME_CANCEL_PUSH: u64 = 0x03;
pub(super) const FRAME_PUSH_PROMISE: u64 = 0x05;
pub(super) const FRAME_GOAWAY: u64 = 0x07;
pub(super) const FRAME_MAX_PUSH_ID: u64 = 0x0d;

/// RFC 9114 reserves these HTTP/2 frame types and makes receiving one a connection error.
pub(super) fn is_reserved_http2_frame(frame_type: u64) -> bool {
    matches!(frame_type, 0x02 | 0x06 | 0x08 | 0x09)
}

/// RFC 9114 makes a frame longer or shorter than its fields H3_FRAME_ERROR.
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

pub fn parse_frames(buf: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < buf.len() {
        let (t, n) = varint::read(buf.get(pos..)?)?;
        pos += n;
        let (len, n) = varint::read(buf.get(pos..)?)?;
        pos += n;
        let len = usize::try_from(len).ok()?;
        let end = pos.checked_add(len)?;
        let payload = buf.get(pos..end)?.to_vec();
        pos = end;
        out.push((t, payload));
    }
    Some(out)
}

/// Partial frames stay buffered; stream data arrives in pieces.
pub(super) fn drain_complete_frames(buf: &mut Vec<u8>) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some((t, n1)) = varint::read(&buf[pos..]) else {
            break;
        };
        let Some((len, n2)) = varint::read(&buf[pos + n1..]) else {
            break;
        };
        let Ok(len) = usize::try_from(len) else {
            buf.clear();
            break;
        };
        let Some(header_len) = n1.checked_add(n2) else {
            buf.clear();
            break;
        };
        let Some(total) = header_len.checked_add(len) else {
            buf.clear();
            break;
        };
        let Some(end) = pos.checked_add(total) else {
            buf.clear();
            break;
        };
        if buf.len() < end {
            break;
        }
        let payload_start = pos + header_len;
        out.push((t, buf[payload_start..end].to_vec()));
        pos = end;
    }
    buf.drain(..pos);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let mut buf = Vec::new();
        encode_frame(&mut buf, FRAME_HEADERS, b"hdr");
        encode_frame(&mut buf, FRAME_DATA, b"body-bytes");
        let frames = parse_frames(&buf).unwrap();
        assert_eq!(frames[0], (FRAME_HEADERS, b"hdr".to_vec()));
        assert_eq!(frames[1], (FRAME_DATA, b"body-bytes".to_vec()));
    }
}
