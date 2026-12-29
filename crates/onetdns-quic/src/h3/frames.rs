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

/// The bytes a frame's type and length take before its payload.
pub(super) fn frame_header_len(frame_type: u64, payload_len: usize) -> usize {
    varint::len(frame_type) + varint::len(payload_len as u64)
}

/// The type and payload length of the frame at the start of `buf`, and the bytes they take; None
/// when they are cut short.
pub(super) fn frame_header(buf: &[u8]) -> Option<(u64, u64, usize)> {
    let (frame_type, type_len) = varint::read(buf)?;
    let (len, len_len) = varint::read(buf.get(type_len..)?)?;
    Some((frame_type, len, type_len + len_len))
}

/// The frames in a buffer as type and payload, read in place. Stops before a frame that is cut
/// short, so stream data that arrives in pieces leaves its partial frame unread.
#[derive(Clone)]
pub struct Frames<'a> {
    unread: &'a [u8],
}

impl<'a> Frames<'a> {
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Self { unread: buf }
    }

    /// Bytes after the last frame read.
    pub(super) fn unread(&self) -> usize {
        self.unread.len()
    }
}

impl<'a> Iterator for Frames<'a> {
    type Item = (u64, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (frame_type, len, start) = frame_header(self.unread)?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        let payload = self.unread.get(start..end)?;
        self.unread = &self.unread[end..];
        Some((frame_type, payload))
    }
}

/// The frames of a whole message; None when the last one is cut short.
pub fn parse_frames(buf: &[u8]) -> Option<Frames<'_>> {
    let mut frames = Frames::new(buf);
    frames.by_ref().for_each(drop);
    (frames.unread() == 0).then_some(Frames::new(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let mut buf = Vec::new();
        encode_frame(&mut buf, FRAME_HEADERS, b"hdr");
        encode_frame(&mut buf, FRAME_DATA, b"body-bytes");
        let frames: Vec<_> = parse_frames(&buf).unwrap().collect();
        assert_eq!(
            frames,
            [
                (FRAME_HEADERS, &b"hdr"[..]),
                (FRAME_DATA, &b"body-bytes"[..])
            ]
        );
    }

    #[test]
    fn a_cut_frame_stays_unread() {
        let mut buf = Vec::new();
        encode_frame(&mut buf, FRAME_HEADERS, b"hdr");
        let whole = buf.len();
        encode_frame(&mut buf, FRAME_DATA, b"body-bytes");
        for cut in whole + 1..buf.len() {
            let mut frames = Frames::new(&buf[..cut]);
            assert_eq!(frames.next(), Some((FRAME_HEADERS, &b"hdr"[..])));
            assert_eq!(frames.next(), None);
            assert_eq!(
                frames.unread(),
                cut - whole,
                "잘린 프레임은 읽지 않고 남겨야 합니다"
            );
            assert!(parse_frames(&buf[..cut]).is_none());
        }
    }
}
