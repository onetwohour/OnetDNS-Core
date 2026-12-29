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

#[cfg(test)]
pub(crate) fn read_frame<S: Read>(stream: &mut S) -> Result<(FrameHeader, Vec<u8>), H2Error> {
    let mut payload = Vec::new();
    read_frame_into(stream, &mut payload).map(|h| (h, payload))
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
mod tests {
    use super::*;

    /// Keeps each write apart.
    #[derive(Default)]
    struct Writes(Vec<Vec<u8>>);

    impl Write for Writes {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.push(data.to_vec());
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_frame_buffer_holds_each_payload_and_never_outgrows_the_largest_frame() {
        let mut wire = Vec::new();
        for len in [10_000, DEFAULT_MAX_FRAME, 3] {
            crate::frame::write_frame(&mut wire, 0, 0, 1, &vec![len as u8; len]);
        }
        let mut wire = std::io::Cursor::new(wire);
        let mut payload = Vec::new();
        for len in [10_000, DEFAULT_MAX_FRAME, 3] {
            let header = read_frame_into(&mut wire, &mut payload).unwrap();
            assert_eq!(header.length as usize, len);
            assert_eq!(payload, vec![len as u8; len]);
            assert!(
                payload.capacity() <= DEFAULT_MAX_FRAME,
                "프레임 버퍼가 가장 큰 프레임보다 커졌습니다"
            );
        }
    }

    #[test]
    fn queued_bytes_go_out_in_whole_records() {
        let body = vec![7; 3 * RECORD];
        let mut out = Outgoing::new(Writes::default());
        out.write_all(b"small").unwrap();
        assert!(
            out.stream().0.is_empty(),
            "보내기 전에는 쓰지 않아야 합니다"
        );
        out.write_all(&body).unwrap();
        out.send().unwrap();
        let writes = &out.stream().0;
        assert_eq!(
            writes.iter().map(Vec::len).collect::<Vec<_>>(),
            [RECORD, 2 * RECORD, 5],
            "레코드를 채워 보내고, 남은 온전한 레코드는 바로 쓰고, 나머지만 쌓아야 합니다"
        );
        assert_eq!(writes.concat(), [&b"small"[..], &body].concat());
    }

    /// Counts its writes and fails each one.
    struct Broken(usize);

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            self.0 += 1;
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_failed_send_leaves_nothing_to_send_again() {
        let mut out = Outgoing::new(Broken(0));
        out.write_all(b"frame").unwrap();
        assert!(out.send().is_err());
        out.send().unwrap();
        assert_eq!(
            out.stream().0,
            1,
            "실패한 쓰기를 다시 하면 읽지 않는 상대가 연결을 한 번 더 붙잡습니다"
        );
    }
}
