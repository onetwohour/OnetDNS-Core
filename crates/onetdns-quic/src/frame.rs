//! QUIC frame encoding and parsing. Frames are read one at a time from the payload, and nothing is
//! held for a count the peer claims, so what a packet costs grows only with its size.

use crate::varint;

/// Stream IDs must stay below 2^62.
pub const MAX_STREAM_COUNT: u64 = 1 << 60;

/// Frame types from RFC 9000.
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
    /// Kept apart from the other blocked frames because its stream ID is checked against the
    /// receive state.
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
        /// 1 to 20 bytes.
        cid: Vec<u8>,
        reset_token: [u8; 16],
    },

    RetireConnectionId(u64),

    PathChallenge([u8; 8]),

    PathResponse([u8; 8]),

    /// A known type whose contents are checked and dropped.
    Other(u64),
}

/// Every read is bounds-checked.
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
    /// None leaves the position unchanged.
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

/// The frames of a decrypted payload, read as they are taken. A frame that cannot be read comes out
/// as None and ends the payload: an unknown type fails the whole packet, as RFC 9000 requires,
/// since frames carry no length and the bytes after it cannot be read.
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

/// Every frame of `payload`, or None when one cannot be read.
#[cfg(test)]
pub(crate) fn parse(payload: &[u8]) -> Option<Vec<Frame>> {
    frames(payload).collect()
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

/// The range count is not trusted for an allocation: ranges are kept only as they are read.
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
    if !(1..=20).contains(&cid_len) {
        return None;
    }
    let cid = c.take(cid_len)?.to_vec();
    let reset_token = c.take(16)?.try_into().ok()?;
    Some(Frame::NewConnectionId {
        sequence,
        retire_prior_to,
        cid,
        reset_token,
    })
}

#[expect(clippy::too_many_lines)]
pub fn encode(out: &mut Vec<u8>, f: &Frame) {
    match f {
        Frame::Padding(n) => out.extend(std::iter::repeat_n(0u8, *n)),
        Frame::Ping => varint::write(out, ftype::PING),
        Frame::HandshakeDone => varint::write(out, ftype::HANDSHAKE_DONE),
        Frame::Crypto { offset, data } => encode_crypto(out, *offset, data),
        Frame::Stream {
            id,
            offset,
            fin,
            data,
        } => encode_stream(out, *id, *offset, *fin, data),
        Frame::ResetStream {
            id,
            error_code,
            final_size,
        } => {
            varint::write(out, ftype::RESET_STREAM);
            varint::write(out, *id);
            varint::write(out, *error_code);
            varint::write(out, *final_size);
        }
        Frame::StopSending { id, error_code } => {
            varint::write(out, ftype::STOP_SENDING);
            varint::write(out, *id);
            varint::write(out, *error_code);
        }
        Frame::Ack {
            largest,
            delay,
            first_range,
            ranges,
        } => {
            varint::write(out, ftype::ACK);
            varint::write(out, *largest);
            varint::write(out, *delay);
            varint::write(out, ranges.len() as u64);
            varint::write(out, *first_range);
            for (gap, len) in ranges {
                varint::write(out, *gap);
                varint::write(out, *len);
            }
        }
        Frame::MaxData(v) => {
            varint::write(out, ftype::MAX_DATA);
            varint::write(out, *v);
        }
        Frame::MaxStreamData { id, max } => {
            varint::write(out, ftype::MAX_STREAM_DATA);
            varint::write(out, *id);
            varint::write(out, *max);
        }
        Frame::MaxStreams { uni, max } => {
            varint::write(
                out,
                if *uni {
                    ftype::MAX_STREAMS_UNI
                } else {
                    ftype::MAX_STREAMS_BIDI
                },
            );
            varint::write(out, *max);
        }
        Frame::StreamDataBlocked { id, limit } => {
            varint::write(out, ftype::STREAM_DATA_BLOCKED);
            varint::write(out, *id);
            varint::write(out, *limit);
        }
        Frame::ConnectionClose {
            error_code,
            frame_type,
            reason,
        } => {
            varint::write(
                out,
                if frame_type.is_some() {
                    ftype::CONNECTION_CLOSE
                } else {
                    ftype::CONNECTION_CLOSE_APP
                },
            );
            varint::write(out, *error_code);
            if let Some(ft) = frame_type {
                varint::write(out, *ft);
            }
            varint::write(out, reason.len() as u64);
            out.extend_from_slice(reason);
        }
        Frame::NewConnectionId {
            sequence,
            retire_prior_to,
            cid,
            reset_token,
        } => {
            varint::write(out, ftype::NEW_CONNECTION_ID);
            varint::write(out, *sequence);
            varint::write(out, *retire_prior_to);
            out.push(cid.len() as u8);
            out.extend_from_slice(cid);
            out.extend_from_slice(reset_token);
        }
        Frame::RetireConnectionId(sequence) => {
            varint::write(out, ftype::RETIRE_CONNECTION_ID);
            varint::write(out, *sequence);
        }
        Frame::PathChallenge(d) => {
            varint::write(out, ftype::PATH_CHALLENGE);
            out.extend_from_slice(d);
        }
        Frame::PathResponse(d) => {
            varint::write(out, ftype::PATH_RESPONSE);
            out.extend_from_slice(d);
        }
        Frame::Other(_) => {}
    }
}

pub(crate) fn encode_crypto(out: &mut Vec<u8>, offset: u64, data: &[u8]) {
    varint::write(out, ftype::CRYPTO);
    varint::write(out, offset);
    varint::write(out, data.len() as u64);
    out.extend_from_slice(data);
}

/// A STREAM frame carrying `data`, which need not be a buffer of its own.
pub(crate) fn encode_stream(out: &mut Vec<u8>, id: u64, offset: u64, fin: bool, data: &[u8]) {
    let mut t = ftype::STREAM | 0x02;
    if offset != 0 {
        t |= 0x04;
    }
    if fin {
        t |= 0x01;
    }
    varint::write(out, t);
    varint::write(out, id);
    if offset != 0 {
        varint::write(out, offset);
    }
    varint::write(out, data.len() as u64);
    out.extend_from_slice(data);
}

/// The bytes [`encode`] writes for `f`, so a frame goes into a packet only where it fits.
pub(crate) fn encoded_len(f: &Frame) -> usize {
    use varint::len as v;
    match f {
        Frame::Padding(n) => *n,
        Frame::Ping => v(ftype::PING),
        Frame::HandshakeDone => v(ftype::HANDSHAKE_DONE),
        Frame::Crypto { offset, data } => {
            v(ftype::CRYPTO) + v(*offset) + v(data.len() as u64) + data.len()
        }
        Frame::Stream {
            id, offset, data, ..
        } => stream_fields(*id, *offset) + v(data.len() as u64) + data.len(),
        Frame::ResetStream {
            id,
            error_code,
            final_size,
        } => v(ftype::RESET_STREAM) + v(*id) + v(*error_code) + v(*final_size),
        Frame::StopSending { id, error_code } => v(ftype::STOP_SENDING) + v(*id) + v(*error_code),
        Frame::Ack {
            largest,
            delay,
            first_range,
            ranges,
        } => {
            v(ftype::ACK)
                + v(*largest)
                + v(*delay)
                + v(ranges.len() as u64)
                + v(*first_range)
                + ranges
                    .iter()
                    .map(|&(gap, len)| v(gap) + v(len))
                    .sum::<usize>()
        }
        Frame::MaxData(max) => v(ftype::MAX_DATA) + v(*max),
        Frame::MaxStreamData { id, max } => v(ftype::MAX_STREAM_DATA) + v(*id) + v(*max),
        Frame::MaxStreams { uni, max } => {
            let kind = if *uni {
                ftype::MAX_STREAMS_UNI
            } else {
                ftype::MAX_STREAMS_BIDI
            };
            v(kind) + v(*max)
        }
        Frame::StreamDataBlocked { id, limit } => {
            v(ftype::STREAM_DATA_BLOCKED) + v(*id) + v(*limit)
        }
        Frame::ConnectionClose {
            error_code,
            frame_type,
            reason,
        } => {
            let kind = if frame_type.is_some() {
                ftype::CONNECTION_CLOSE
            } else {
                ftype::CONNECTION_CLOSE_APP
            };
            v(kind)
                + v(*error_code)
                + frame_type.map_or(0, v)
                + v(reason.len() as u64)
                + reason.len()
        }
        Frame::NewConnectionId {
            sequence,
            retire_prior_to,
            cid,
            reset_token,
        } => {
            v(ftype::NEW_CONNECTION_ID)
                + v(*sequence)
                + v(*retire_prior_to)
                + 1
                + cid.len()
                + reset_token.len()
        }
        Frame::RetireConnectionId(sequence) => v(ftype::RETIRE_CONNECTION_ID) + v(*sequence),
        Frame::PathChallenge(d) => v(ftype::PATH_CHALLENGE) + d.len(),
        Frame::PathResponse(d) => v(ftype::PATH_RESPONSE) + d.len(),
        Frame::Other(_) => 0,
    }
}

/// The bytes [`encode_stream`] writes before the data's length.
pub(crate) fn stream_fields(id: u64, offset: u64) -> usize {
    let offset_len = if offset == 0 { 0 } else { varint::len(offset) };
    1 + varint::len(id) + offset_len
}

/// The most data a STREAM or CRYPTO frame carries in `room` bytes, `fields` of them taken by the
/// fields before its length; None when not even an empty one fits.
pub(crate) fn data_fits(fields: usize, room: usize) -> Option<usize> {
    let room = room.checked_sub(fields)?;
    let mut n = room.checked_sub(1)?;
    while n > 0 && n + varint::len(n as u64) > room {
        n -= 1;
    }
    Some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(f: Frame) {
        let mut buf = Vec::new();
        encode(&mut buf, &f);
        assert_eq!(encoded_len(&f), buf.len(), "{f:?} 의 길이를 잘못 셉니다");
        let parsed = parse(&buf).unwrap();
        assert_eq!(parsed.len(), 1, "프레임 1개");
        assert_eq!(parsed[0], f);
    }

    #[test]
    /// Every frame sent is measured before it is written, so each length must match the encoding
    /// at every varint width.
    fn encoded_len_matches_encode_at_every_varint_width() {
        for n in [
            0,
            63,
            64,
            16_383,
            16_384,
            (1 << 30) - 1,
            1 << 30,
            (1 << 62) - 1,
        ] {
            for f in [
                Frame::Padding(3),
                Frame::MaxData(n),
                Frame::MaxStreamData { id: n, max: n },
                Frame::StreamDataBlocked { id: n, limit: n },
                Frame::MaxStreams { uni: true, max: n },
                Frame::ResetStream {
                    id: n,
                    error_code: n,
                    final_size: n,
                },
                Frame::Crypto {
                    offset: n,
                    data: vec![7; 70],
                },
                Frame::Stream {
                    id: n,
                    offset: n,
                    fin: false,
                    data: vec![7; 70],
                },
                Frame::Ack {
                    largest: n,
                    delay: n,
                    first_range: n,
                    ranges: vec![(n, n), (1, 2)],
                },
                Frame::ConnectionClose {
                    error_code: n,
                    frame_type: Some(n),
                    reason: vec![b'x'; 70],
                },
                Frame::PathChallenge([1; 8]),
                Frame::PathResponse([2; 8]),
            ] {
                let mut buf = Vec::new();
                encode(&mut buf, &f);
                assert_eq!(encoded_len(&f), buf.len(), "{f:?} 의 길이를 잘못 셉니다");
            }
        }
    }

    #[test]
    fn crypto_roundtrip() {
        roundtrip(Frame::Crypto {
            offset: 0,
            data: b"ClientHello...".to_vec(),
        });
        roundtrip(Frame::Crypto {
            offset: 1200,
            data: vec![0xAB; 300],
        });
    }

    #[test]
    fn stream_roundtrip() {
        roundtrip(Frame::Stream {
            id: 0,
            offset: 0,
            fin: true,
            data: b"\x00\x20dnsquery".to_vec(),
        });
        roundtrip(Frame::Stream {
            id: 4,
            offset: 100,
            fin: false,
            data: vec![1, 2, 3],
        });
        roundtrip(Frame::ResetStream {
            id: 4,
            error_code: 0x10,
            final_size: 123,
        });
        roundtrip(Frame::StopSending {
            id: 8,
            error_code: 0x11,
        });
    }

    #[test]
    fn ack_roundtrip() {
        roundtrip(Frame::Ack {
            largest: 10,
            delay: 3,
            first_range: 5,
            ranges: vec![(1, 2), (0, 1)],
        });
    }

    #[test]
    fn close_and_simple_roundtrip() {
        roundtrip(Frame::ConnectionClose {
            error_code: 0,
            frame_type: Some(0),
            reason: b"bye".to_vec(),
        });
        roundtrip(Frame::ConnectionClose {
            error_code: 1,
            frame_type: None,
            reason: vec![],
        });
        roundtrip(Frame::HandshakeDone);
        roundtrip(Frame::Ping);
        roundtrip(Frame::MaxStreams {
            uni: true,
            max: 100,
        });
    }

    #[test]
    fn connection_id_frames_roundtrip() {
        roundtrip(Frame::NewConnectionId {
            sequence: 3,
            retire_prior_to: 2,
            cid: vec![0x5a; 20],
            reset_token: [0xc3; 16],
        });
        roundtrip(Frame::RetireConnectionId(7));
    }

    #[test]
    fn new_connection_id_rejects_bad_lengths() {
        let frame_with = |cid_len: u8, token_len: usize| {
            let mut buf = Vec::new();
            varint::write(&mut buf, ftype::NEW_CONNECTION_ID);
            varint::write(&mut buf, 1);
            varint::write(&mut buf, 0);
            buf.push(cid_len);
            buf.extend(std::iter::repeat_n(1u8, usize::from(cid_len)));
            buf.extend(std::iter::repeat_n(2u8, token_len));
            buf
        };
        assert!(parse(&frame_with(8, 16)).is_some());
        assert!(parse(&frame_with(0, 16)).is_none(), "길이 0 식별자");
        assert!(
            parse(&frame_with(21, 16)).is_none(),
            "20 바이트를 넘는 식별자"
        );
        assert!(parse(&frame_with(8, 15)).is_none(), "잘린 재설정 토큰");
    }

    #[test]
    fn parses_multiple_frames_and_padding() {
        let mut buf = Vec::new();
        encode(&mut buf, &Frame::Ping);
        buf.extend([0u8, 0, 0]);
        encode(
            &mut buf,
            &Frame::Crypto {
                offset: 0,
                data: vec![9, 9],
            },
        );
        let fs = parse(&buf).unwrap();
        assert_eq!(fs[0], Frame::Ping);
        assert_eq!(fs[1], Frame::Padding(3));
        assert_eq!(
            fs[2],
            Frame::Crypto {
                offset: 0,
                data: vec![9, 9]
            }
        );
    }

    #[test]
    fn unknown_frame_errors() {
        assert!(parse(&[0x3f]).is_none());
    }

    #[test]
    /// A range count the payload does not hold fails when the ranges run out, and the parser holds
    /// no more for it than for the ranges that are there.
    fn parser_rejects_claimed_counts_and_invalid_connection_ids() {
        let ack_claiming = |count: u64| {
            let mut ack = Vec::new();
            for field in [ftype::ACK, 9, 0, count, 0, 1, 2] {
                varint::write(&mut ack, field);
            }
            ack
        };
        let one = ack_claiming(1);
        let claimed = ack_claiming((1 << 62) - 1);
        assert_eq!(parse(&one).unwrap().len(), 1);
        assert!(parse(&claimed).is_none());
        assert!(
            onetdns_core::test_alloc::peak(|| parse(&claimed))
                <= onetdns_core::test_alloc::peak(|| parse(&one))
        );

        let mut bad_cid = Vec::new();
        varint::write(&mut bad_cid, ftype::NEW_CONNECTION_ID);
        varint::write(&mut bad_cid, 1);
        varint::write(&mut bad_cid, 2);
        bad_cid.push(0);
        bad_cid.extend_from_slice(&[0; 16]);
        assert!(parse(&bad_cid).is_none());

        assert!(parse(&[ftype::NEW_TOKEN as u8, 0]).is_none());
    }

    #[test]
    fn frames_end_at_the_first_frame_that_cannot_be_read() {
        let payload = [0x1f, ftype::PING as u8];
        assert_eq!(frames(&payload).collect::<Vec<_>>(), [None]);
    }

    #[test]
    fn cursor_rejects_offset_overflow_without_advancing() {
        let mut cursor = Cursor { b: &[0], pos: 1 };
        assert!(cursor.take(usize::MAX).is_none());
        assert_eq!(cursor.pos, 1);
    }

    #[cfg(target_pointer_width = "32")]
    #[test]
    fn parser_rejects_varint_lengths_wider_than_usize() {
        let mut crypto = Vec::new();
        varint::write(&mut crypto, ftype::CRYPTO);
        varint::write(&mut crypto, 0);
        varint::write(&mut crypto, u64::from(u32::MAX) + 1);
        assert!(parse(&crypto).is_none());
    }

    #[test]
    fn quic_parsers_no_panic_on_adversarial_input() {
        let mut fields = onetdns_http2::Fields::default();
        let mut seed: u32 = 0x1357_9bdf;
        let mut rng = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for _ in 0..30000 {
            let len = (rng() % 128) as usize;
            let v: Vec<u8> = (0..len).map(|_| (rng() & 0xff) as u8).collect();
            let _ = parse(&v);
            let _ = crate::varint::read(&v);
            let _ = crate::qpack::decode(&v, &mut fields, |_| true);
            let _ = crate::h3::parse_frames(&v);
            let _ = crate::params::TransportParams::decode(&v);
        }
    }
}
