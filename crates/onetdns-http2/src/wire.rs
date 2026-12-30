use std::io::{Read, Write};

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

/// A TLS record carries at most this much plaintext.
pub(crate) const RECORD: usize = 16 * 1024;

/// Frames queued for the peer, and the stream they go out on. They leave together before the
/// connection next reads, so an answer and the window updates for its request share a TLS record
/// and a system call.
pub(crate) struct Outgoing<S> {
    stream: S,
    /// Less than a record.
    queued: Vec<u8>,
}

impl<S: Write> Outgoing<S> {
    pub(crate) fn new(stream: S) -> Self {
        Self {
            stream,
            queued: Vec::new(),
        }
    }

    /// The stream itself, to read from and to move its deadline. Send before reading: the peer may
    /// wait for the queued frames before it sends anything more.
    pub(crate) fn stream(&mut self) -> &mut S {
        &mut self.stream
    }

    pub(crate) fn send(&mut self) -> Result<(), H2Error> {
        self.send_queued().map_err(|_| H2Error::Io)
    }

    fn send_queued(&mut self) -> std::io::Result<()> {
        if self.queued.is_empty() {
            return Ok(());
        }
        let sent = self.stream.write_all(&self.queued);
        // After a failed write the peer may hold part of a frame, so nothing queued can follow it.
        self.queued.clear();
        sent
    }
}

impl<S: Write> Write for Outgoing<S> {
    /// Fills the queue to a record and sends it. Of the rest, whole records go out without being
    /// copied and what is left is queued, so records leave full and the queue stays under one.
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let Some((head, rest)) = data.split_at_checked(RECORD - self.queued.len()) else {
            self.queued.extend_from_slice(data);
            return Ok(data.len());
        };
        self.queued.extend_from_slice(head);
        self.send_queued()?;
        let (whole, left) = rest.split_at(rest.len() - rest.len() % RECORD);
        if !whole.is_empty() {
            self.stream.write_all(whole)?;
        }
        self.queued.extend_from_slice(left);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.send_queued()?;
        self.stream.flush()
    }
}

/// Writes the header and the payload apart; `Outgoing` gathers them into one write.
pub(crate) fn send_frame<S: Write>(
    stream: &mut S,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<(), H2Error> {
    let header = FrameHeader::new(frame_type, flags, stream_id, payload.len() as u32).encode();
    stream
        .write_all(&header)
        .and_then(|()| stream.write_all(payload))
        .map_err(|_| H2Error::Io)
}

/// Distinguishes a closed connection from other errors.
pub(crate) fn read_exact<S: Read>(stream: &mut S, buf: &mut [u8]) -> Result<(), H2Error> {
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
