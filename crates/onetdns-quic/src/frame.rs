use crate::cid::Cid;
use crate::varint;

/// Stream IDs stay below 2^62.
pub const MAX_STREAM_COUNT: u64 = 1 << 60;

/// RFC 9000.
pub mod ftype {
    pub const PADDING: u64 = 0x00;
    pub const PING: u64 = 0x01;
    pub const ACK: u64 = 0x02;
    pub const ACK_ECN: u64 = 0x03;
    pub const RESET_STREAM: u64 = 0x04;
    pub const STOP_SENDING: u64 = 0x05;
    pub const CRYPTO: u64 = 0x06;
    /// The low three bits say which fields are present.
    pub const NEW_TOKEN: u64 = 0x07;
    pub const STREAM: u64 = 0x08;
    pub const MAX_DATA: u64 = 0x10;
    pub const MAX_STREAM_DATA: u64 = 0x11;
    pub const MAX_STREAMS_BIDI: u64 = 0x12;
    pub const MAX_STREAMS_UNI: u64 = 0x13;
    pub const DATA_BLOCKED: u64 = 0x14;
    pub const STREAM_DATA_BLOCKED: u64 = 0x15;
    pub const STREAMS_BLOCKED_BIDI: u64 = 0x16;
    pub const STREAMS_BLOCKED_UNI: u64 = 0x17;
    pub const NEW_CONNECTION_ID: u64 = 0x18;
    pub const RETIRE_CONNECTION_ID: u64 = 0x19;
    pub const PATH_CHALLENGE: u64 = 0x1a;
    pub const PATH_RESPONSE: u64 = 0x1b;
    pub const CONNECTION_CLOSE: u64 = 0x1c;
    pub const CONNECTION_CLOSE_APP: u64 = 0x1d;
    pub const HANDSHAKE_DONE: u64 = 0x1e;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Padding(usize),
    Ping,
    Ack {
        largest: u64,
        delay: u64,
        first_range: u64,
        /// `(gap, length)` pairs after the first range, as on the wire.
        ranges: Vec<(u64, u64)>,
    },
    Crypto {
        offset: u64,
        data: Vec<u8>,
    },
    Stream {
        id: u64,
        offset: u64,
        fin: bool,
        data: Vec<u8>,
    },
    ResetStream {
        id: u64,
        error_code: u64,
        final_size: u64,
    },
    StopSending {
        id: u64,
        error_code: u64,
    },
    MaxData(u64),
    MaxStreamData {
        id: u64,
        max: u64,
    },
    MaxStreams {
        uni: bool,
        max: u64,
    },
    StreamDataBlocked {
        id: u64,
        limit: u64,
    },
    ConnectionClose {
        error_code: u64,
        frame_type: Option<u64>,
        reason: Vec<u8>,
    },
    HandshakeDone,

    NewConnectionId {
        /// The handshake connection ID is 0.
        sequence: u64,
        retire_prior_to: u64,
        cid: Cid,
        reset_token: [u8; 16],
    },

    RetireConnectionId(u64),

    PathChallenge([u8; 8]),

    PathResponse([u8; 8]),

    Other(u64),
}

struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn vi(&mut self) -> Option<u64> {
        let (v, n) = varint::read(self.b.get(self.pos..)?)?;
        self.pos += n;
        Some(v)
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.b.get(self.pos..end)?;
        self.pos += n;
        Some(s)
    }
    fn rest(&mut self) -> &'a [u8] {
        let s = &self.b[self.pos..];
        self.pos = self.b.len();
        s
    }
    fn empty(&self) -> bool {
        self.pos >= self.b.len()
    }
}

/// RFC 9000: an unknown type fails the packet, as frames carry no length.
pub fn frames(payload: &[u8]) -> Frames<'_> {
    Frames(Cursor { b: payload, pos: 0 })
}

pub struct Frames<'a>(Cursor<'a>);

impl Iterator for Frames<'_> {
    type Item = Option<Frame>;

    fn next(&mut self) -> Option<Option<Frame>> {
        if self.0.empty() {
            return None;
        }
        let frame = read_frame(&mut self.0);
        if frame.is_none() {
            self.0.pos = self.0.b.len();
        }
        Some(frame)
    }
}

fn read_frame(c: &mut Cursor<'_>) -> Option<Frame> {
    let t = c.vi()?;
    let f = match t {
        ftype::PADDING => {
            let mut n = 1;
            while c.b.get(c.pos) == Some(&0) {
                c.pos += 1;
                n += 1;
            }
            Frame::Padding(n)
        }
        ftype::PING => Frame::Ping,
        ftype::ACK | ftype::ACK_ECN => read_ack(c, t == ftype::ACK_ECN)?,
        ftype::CRYPTO => {
            let offset = c.vi()?;
            let len = usize::try_from(c.vi()?).ok()?;
            let data = c.take(len)?.to_vec();
            Frame::Crypto { offset, data }
        }
        t if (ftype::STREAM..=ftype::STREAM + 7).contains(&t) => read_stream(c, t)?,
        ftype::MAX_DATA => Frame::MaxData(c.vi()?),
        ftype::MAX_STREAM_DATA => {
            let id = c.vi()?;
            Frame::MaxStreamData { id, max: c.vi()? }
        }
        ftype::MAX_STREAMS_BIDI | ftype::MAX_STREAMS_UNI => {
            let max = c.vi()?;
            if max > MAX_STREAM_COUNT {
                return None;
            }
            Frame::MaxStreams {
                uni: t == ftype::MAX_STREAMS_UNI,
                max,
            }
        }
        ftype::CONNECTION_CLOSE | ftype::CONNECTION_CLOSE_APP => {
            let error_code = c.vi()?;
            let frame_type = if t == ftype::CONNECTION_CLOSE {
                Some(c.vi()?)
            } else {
                None
            };
            let len = usize::try_from(c.vi()?).ok()?;
            let reason = c.take(len)?.to_vec();
            Frame::ConnectionClose {
                error_code,
                frame_type,
                reason,
            }
        }
        ftype::HANDSHAKE_DONE => Frame::HandshakeDone,
        ftype::RESET_STREAM => {
            let id = c.vi()?;
            let error_code = c.vi()?;
            let final_size = c.vi()?;
            Frame::ResetStream {
                id,
                error_code,
                final_size,
            }
        }
        ftype::STOP_SENDING => Frame::StopSending {
            id: c.vi()?,
            error_code: c.vi()?,
        },
        ftype::NEW_TOKEN => {
            let len = usize::try_from(c.vi()?).ok()?;
            if len == 0 {
                return None;
            }
            c.take(len)?;
            Frame::Other(t)
        }
        ftype::DATA_BLOCKED => {
            c.vi()?;
            Frame::Other(t)
        }
        ftype::STREAM_DATA_BLOCKED => {
            let id = c.vi()?;
            Frame::StreamDataBlocked { id, limit: c.vi()? }
        }
        ftype::STREAMS_BLOCKED_BIDI | ftype::STREAMS_BLOCKED_UNI => {
            // RFC 9000 makes a count above 2^60 a connection error.
            if c.vi()? > MAX_STREAM_COUNT {
                return None;
            }
            Frame::Other(t)
        }
        ftype::NEW_CONNECTION_ID => read_new_connection_id(c)?,
        ftype::RETIRE_CONNECTION_ID => Frame::RetireConnectionId(c.vi()?),
        ftype::PATH_CHALLENGE => Frame::PathChallenge(c.take(8)?.try_into().ok()?),
        ftype::PATH_RESPONSE => Frame::PathResponse(c.take(8)?.try_into().ok()?),
        _ => return None,
    };
    Some(f)
}

/// The count is not trusted for an allocation.
fn read_ack(c: &mut Cursor<'_>, ecn: bool) -> Option<Frame> {
    let largest = c.vi()?;
    let delay = c.vi()?;
    let count = c.vi()?;
    let first_range = c.vi()?;
    let mut ranges = Vec::new();
    for _ in 0..count {
        let gap = c.vi()?;
        let len = c.vi()?;
        ranges.push((gap, len));
    }
    if ecn {
        c.vi()?;
        c.vi()?;
        c.vi()?;
    }
    Some(Frame::Ack {
        largest,
        delay,
        first_range,
        ranges,
    })
}

fn read_stream(c: &mut Cursor<'_>, t: u64) -> Option<Frame> {
    let id = c.vi()?;
    let offset = if t & 0x04 != 0 { c.vi()? } else { 0 };
    let fin = t & 0x01 != 0;
    let data = if t & 0x02 != 0 {
        let len = usize::try_from(c.vi()?).ok()?;
        c.take(len)?.to_vec()
    } else {
        c.rest().to_vec()
    };
    Some(Frame::Stream {
        id,
        offset,
        fin,
        data,
    })
}

fn read_new_connection_id(c: &mut Cursor<'_>) -> Option<Frame> {
    let sequence = c.vi()?;
    let retire_prior_to = c.vi()?;
    if retire_prior_to > sequence {
        return None;
    }
    let cid_len = usize::from(*c.take(1)?.first()?);
    let cid = Cid::new(c.take(cid_len)?).filter(|cid| !cid.is_empty())?;
    let reset_token = c.take(16)?.try_into().ok()?;
    Some(Frame::NewConnectionId {
        sequence,
        retire_prior_to,
        cid,
        reset_token,
    })
}

pub(crate) trait Sink {
    fn varint(&mut self, value: u64);
    fn bytes(&mut self, bytes: &[u8]);
    fn zeros(&mut self, count: usize);

    #[inline]
    fn varints<const N: usize>(&mut self, values: [u64; N]) {
        for value in values {
            self.varint(value);
        }
    }

    #[inline]
    fn sized(&mut self, bytes: &[u8]) {
        self.varint(bytes.len() as u64);
        self.bytes(bytes);
    }
}

impl Sink for Vec<u8> {
    #[inline]
    fn varint(&mut self, value: u64) {
        varint::write(self, value);
    }

    #[inline]
    fn bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    fn zeros(&mut self, count: usize) {
        self.resize(self.len() + count, 0);
    }
}

struct Length(usize);

impl Sink for Length {
    #[inline]
    fn varint(&mut self, value: u64) {
        self.0 += varint::len(value);
    }

    #[inline]
    fn bytes(&mut self, bytes: &[u8]) {
        self.0 += bytes.len();
    }

    fn zeros(&mut self, count: usize) {
        self.0 += count;
    }
}

pub fn encode(out: &mut Vec<u8>, f: &Frame) {
    write_frame(out, f);
}

pub(crate) fn encoded_len(f: &Frame) -> usize {
    let mut length = Length(0);
    write_frame(&mut length, f);
    length.0
}

fn write_frame(out: &mut impl Sink, f: &Frame) {
    match *f {
        Frame::Padding(count) => out.zeros(count),
        Frame::Ping => out.varint(ftype::PING),
        Frame::HandshakeDone => out.varint(ftype::HANDSHAKE_DONE),
        Frame::Crypto { offset, ref data } => encode_crypto(out, offset, data),
        Frame::Stream {
            id,
            offset,
            fin,
            ref data,
        } => encode_stream(out, id, offset, fin, data),
        Frame::ResetStream {
            id,
            error_code,
            final_size,
        } => out.varints([ftype::RESET_STREAM, id, error_code, final_size]),
        Frame::StopSending { id, error_code } => {
            out.varints([ftype::STOP_SENDING, id, error_code]);
        }
        Frame::Ack {
            largest,
            delay,
            first_range,
            ref ranges,
        } => {
            let count = ranges.len() as u64;
            out.varints([ftype::ACK, largest, delay, count, first_range]);
            for &(gap, len) in ranges {
                out.varints([gap, len]);
            }
        }
        Frame::MaxData(max) => out.varints([ftype::MAX_DATA, max]),
        Frame::MaxStreamData { id, max } => out.varints([ftype::MAX_STREAM_DATA, id, max]),
        Frame::MaxStreams { uni: true, max } => out.varints([ftype::MAX_STREAMS_UNI, max]),
        Frame::MaxStreams { uni: false, max } => out.varints([ftype::MAX_STREAMS_BIDI, max]),
        Frame::StreamDataBlocked { id, limit } => {
            out.varints([ftype::STREAM_DATA_BLOCKED, id, limit]);
        }
        Frame::ConnectionClose {
            error_code,
            frame_type,
            ref reason,
        } => {
            match frame_type {
                Some(at) => out.varints([ftype::CONNECTION_CLOSE, error_code, at]),
                None => out.varints([ftype::CONNECTION_CLOSE_APP, error_code]),
            }
            out.sized(reason);
        }
        Frame::NewConnectionId {
            sequence,
            retire_prior_to,
            ref cid,
            ref reset_token,
        } => {
            out.varints([ftype::NEW_CONNECTION_ID, sequence, retire_prior_to]);
            out.bytes(&[cid.len() as u8]);
            out.bytes(cid);
            out.bytes(reset_token);
        }
        Frame::RetireConnectionId(sequence) => {
            out.varints([ftype::RETIRE_CONNECTION_ID, sequence]);
        }
        Frame::PathChallenge(ref data) => {
            out.varint(ftype::PATH_CHALLENGE);
            out.bytes(data);
        }
        Frame::PathResponse(ref data) => {
            out.varint(ftype::PATH_RESPONSE);
            out.bytes(data);
        }
        Frame::Other(_) => {}
    }
}

#[inline]
pub(crate) fn encode_crypto(out: &mut impl Sink, offset: u64, data: &[u8]) {
    out.varints([ftype::CRYPTO, offset]);
    out.sized(data);
}

#[inline]
pub(crate) fn encode_stream(out: &mut impl Sink, id: u64, offset: u64, fin: bool, data: &[u8]) {
    let kind = ftype::STREAM | 0x02 | u64::from(fin);
    if offset == 0 {
        out.varints([kind, id]);
    } else {
        out.varints([kind | 0x04, id, offset]);
    }
    out.sized(data);
}

pub(crate) fn stream_fields(id: u64, offset: u64) -> usize {
    let offset_len = if offset == 0 { 0 } else { varint::len(offset) };
    1 + varint::len(id) + offset_len
}

pub(crate) fn data_fits(fields: usize, room: usize) -> Option<usize> {
    let room = room.checked_sub(fields)?;
    let mut n = room.checked_sub(1)?;
    while n > 0 && n + varint::len(n as u64) > room {
        n -= 1;
    }
    Some(n)
}

#[cfg(test)]
#[path = "../tests/unit/frame.rs"]
mod tests;
