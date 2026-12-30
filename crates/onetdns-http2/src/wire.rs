use std::io::Read;

use crate::frame::{flags, FrameHeader, DEFAULT_MAX_FRAME, FRAME_HEADER_LEN};
use crate::{reserve_within, H2Error};

/// Reads a frame, its payload into `payload`, which keeps its capacity from frame to frame. Checks
/// the length cap before growing it; trusting the declared length would let one 9-byte header
/// allocate 16 MiB.
pub(crate) fn read_frame_into<S: Read>(
    stream: &mut S,
    payload: &mut Vec<u8>,
) -> Result<FrameHeader, H2Error> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    match stream.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(H2Error::Closed),
        Err(_) => return Err(H2Error::Io),
    }
    let h = FrameHeader::parse(&hdr).ok_or(H2Error::Protocol)?;
    let len = payload_len(&h)?;
    reserve_within(payload, len, DEFAULT_MAX_FRAME);
    payload.resize(len, 0);
    read_exact(stream, payload)?;
    Ok(h)
}

/// The payload length `header` declares. This side never advertises a larger frame size than the
/// default, so a longer frame breaks the protocol.
pub(crate) fn payload_len(header: &FrameHeader) -> Result<usize, H2Error> {
    let len = header.length as usize;
    if len > DEFAULT_MAX_FRAME {
        return Err(H2Error::Protocol);
    }
    Ok(len)
}

/// Distinguishes a closed connection from other errors.
fn read_exact<S: Read>(stream: &mut S, buf: &mut [u8]) -> Result<(), H2Error> {
    match stream.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(H2Error::Closed),
        Err(_) => Err(H2Error::Io),
    }
}

/// Removes padding and priority fields from a HEADERS payload, leaving the header block. A pad
/// length larger than the remaining payload is refused instead of underflowing.
pub(crate) fn strip_headers(payload: &[u8], fl: u8) -> Result<&[u8], H2Error> {
    let mut p = payload;
    let mut pad = 0usize;
    if fl & flags::PADDED != 0 {
        pad = *p.first().ok_or(H2Error::Protocol)? as usize;
        p = &p[1..];
    }
    if fl & flags::PRIORITY != 0 {
        if p.len() < 5 {
            return Err(H2Error::Protocol);
        }
        p = &p[5..];
    }
    if pad > p.len() {
        return Err(H2Error::Protocol);
    }
    Ok(&p[..p.len() - pad])
}

/// Removes padding from a DATA payload, with the same length check as `strip_headers`.
pub(crate) fn strip_padding(payload: &[u8], fl: u8) -> Result<&[u8], H2Error> {
    if fl & flags::PADDED == 0 {
        return Ok(payload);
    }
    let pad = *payload.first().ok_or(H2Error::Protocol)? as usize;
    let body = &payload[1..];
    if pad > body.len() {
        return Err(H2Error::Protocol);
    }
    Ok(&body[..body.len() - pad])
}

#[cfg(test)]
#[path = "../tests/unit/wire.rs"]
mod tests;
