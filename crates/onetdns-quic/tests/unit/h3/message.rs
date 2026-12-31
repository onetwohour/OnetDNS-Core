use onetdns_core::fuzz::{havoc, Rng};

use super::*;
use crate::h3::testing::{encoded_headers, frames_in, message};

const INTERIM: &[u8] = b"interim";
const HEAD: &[u8] = b"head";
const UNKNOWN: u64 = 0x21;

#[derive(Debug, PartialEq, Eq)]
struct Taken {
    heads: Vec<Vec<u8>>,
    content: Vec<u8>,
}

fn read_by(size: usize, stream: &[u8], role: Role) -> Result<Taken, Broken> {
    let (mut message, mut heads, mut buf) = (Message::default(), Vec::new(), Vec::new());
    for piece in stream.chunks(size) {
        buf.extend_from_slice(piece);
        let len = message.read(&mut buf, role, |part| {
            if let Read::Head(section) = part {
                heads.push(section.to_vec());
                return Ok(section != INTERIM);
            }
            Ok::<_, Broken>(true)
        })?;
        buf.truncate(len);
    }
    message.end(buf.len())?;
    let content = buf;
    Ok(Taken { heads, content })
}

fn read(stream: &[u8]) -> Result<Taken, Broken> {
    read_by(usize::MAX, stream, Role::Server)
}

#[test]
fn a_message_reads_the_same_however_it_is_split() {
    let trailers = encoded_headers(&[(b"x-checksum", b"abc")]);
    let stream = message(&[
        (UNKNOWN, b"reserved"),
        (FRAME_HEADERS, INTERIM),
        (FRAME_HEADERS, HEAD),
        (FRAME_DATA, b"an answer"),
        (UNKNOWN, b""),
        (UNKNOWN, b"more reserved"),
        (FRAME_DATA, b""),
        (FRAME_DATA, b" in pieces"),
        (FRAME_HEADERS, &trailers),
        (UNKNOWN, b"at the end"),
    ]);
    let whole = Taken {
        heads: vec![INTERIM.to_vec(), HEAD.to_vec()],
        content: b"an answer in pieces".to_vec(),
    };
    for size in 1..=stream.len() {
        for role in [Role::Client, Role::Server] {
            let taken = read_by(size, &stream, role);
            assert_eq!(taken.as_ref(), Ok(&whole), "{size} 바이트씩, {role:?}");
        }
    }
}

#[test]
fn any_stream_reads_the_same_however_it_is_split() {
    let trailers = encoded_headers(&[(b"x-checksum", b"abc")]);
    let seeds = [
        message(&[(FRAME_HEADERS, HEAD), (FRAME_DATA, b"content")]),
        message(&[
            (FRAME_HEADERS, INTERIM),
            (FRAME_HEADERS, HEAD),
            (UNKNOWN, b"reserved"),
            (FRAME_DATA, b"content"),
            (FRAME_HEADERS, &trailers),
        ]),
    ];
    let mut rng = Rng::new(0x4833);
    for round in 0..4000 {
        let stream = havoc(&mut rng, &seeds[round % seeds.len()]);
        let whole = read(&stream);
        for size in [1, 1 + rng.below(9)] {
            let split = read_by(size, &stream, Role::Server);
            assert_eq!(split, whole, "{size} 바이트씩: {stream:02x?}");
        }
    }
}

#[test]
fn only_a_whole_frame_can_end_a_message() {
    let frames: [(u64, &[u8]); 4] = [
        (FRAME_HEADERS, INTERIM),
        (FRAME_HEADERS, HEAD),
        (FRAME_DATA, b"content"),
        (UNKNOWN, b"reserved"),
    ];
    let stream = message(&frames);
    let ends: Vec<usize> = (0..=frames.len())
        .map(|count| message(&frames[..count]).len())
        .collect();
    for cut in 0..=stream.len() {
        let expected = match ends.iter().position(|end| *end == cut) {
            None => Err(H3Error::FrameError.into()),
            Some(0 | 1) => Err(Broken::Message),
            Some(_) => Ok(()),
        };
        let taken = read(&stream[..cut]).map(|_| ());
        assert_eq!(taken, expected, "{cut} 바이트에서 끝난 메시지");
    }
}

#[test]
fn what_is_ignored_is_never_held() {
    let mut message = Message::default();
    let mut buf = Vec::new();
    varint::write(&mut buf, UNKNOWN);
    varint::write(&mut buf, 1 << 40);
    for _ in 0..3 {
        buf.extend_from_slice(&[7; 1000]);
        let ignored = |_: Read<'_>| -> Result<bool, Broken> {
            panic!("모르는 프레임을 넘겼습니다")
        };
        assert_eq!(message.read(&mut buf, Role::Server, ignored), Ok(0));
        buf.clear();
    }
    assert_eq!(message.end(0), Err(H3Error::FrameError.into()));
}

#[test]
fn content_stays_where_it_arrived() {
    let content = b"content in two pieces";
    let mut buf = message(&[
        (FRAME_HEADERS, HEAD),
        (FRAME_DATA, &content[..5]),
        (UNKNOWN, b"reserved"),
        (FRAME_DATA, &content[5..]),
    ]);
    let mut lengths = Vec::new();
    let len = Message::default().read(&mut buf, Role::Client, |part| {
        if let Read::Content(len) = part {
            lengths.push(len);
        }
        Ok::<_, Broken>(true)
    });
    assert_eq!(len, Ok(content.len()));
    assert_eq!(buf[..content.len()], content[..]);
    assert_eq!(lengths, [5, content.len()]);
}

#[test]
fn frames_out_of_place_break_the_connection() {
    let after_head = |frame_type| message(&[(FRAME_HEADERS, HEAD), (frame_type, &[0])]);
    let unexpected = Err(H3Error::FrameUnexpected.into());
    for role in [Role::Server, Role::Client] {
        for frame_type in [
            FRAME_SETTINGS,
            FRAME_CANCEL_PUSH,
            FRAME_GOAWAY,
            FRAME_MAX_PUSH_ID,
            0x02,
            0x06,
            0x08,
            0x09,
        ] {
            let taken = read_by(usize::MAX, &after_head(frame_type), role);
            assert_eq!(taken, unexpected, "0x{frame_type:x} ({role:?})");
        }
        for frames in [
            &[(FRAME_DATA, HEAD)][..],
            &[(FRAME_HEADERS, INTERIM), (FRAME_DATA, HEAD)],
        ] {
            let taken = read_by(usize::MAX, &message(frames), role);
            assert_eq!(taken, unexpected, "헤더보다 먼저 온 본문 ({role:?})");
        }
    }
    let promise = after_head(FRAME_PUSH_PROMISE);
    assert_eq!(read_by(usize::MAX, &promise, Role::Server), unexpected);
    let to_client = read_by(usize::MAX, &promise, Role::Client);
    assert_eq!(to_client, Err(H3Error::IdError.into()), "허락한 푸시 없음");
}

#[test]
fn trailers_end_the_message_and_name_no_pseudo_header() {
    let trailers = encoded_headers(&[(b"x-checksum", b"abc")]);
    let after_trailers = |frame_type| {
        message(&[
            (FRAME_HEADERS, HEAD),
            (FRAME_HEADERS, &trailers),
            (frame_type, &trailers),
        ])
    };
    for frame_type in [FRAME_DATA, FRAME_HEADERS] {
        let taken = read(&after_trailers(frame_type));
        assert_eq!(taken, Err(H3Error::FrameUnexpected.into()));
    }
    for field in [
        (&b":path"[..], &b"/other"[..]),
        (b"te", b"trailers"),
        (b"connection", b"close"),
    ] {
        let trailers = encoded_headers(&[field]);
        let taken = read(&message(&[
            (FRAME_HEADERS, HEAD),
            (FRAME_HEADERS, &trailers),
        ]));
        assert_eq!(taken, Err(Broken::Message), "{field:?}");
    }
    let undecodable = message(&[(FRAME_HEADERS, HEAD), (FRAME_HEADERS, &[0, 0, 0xff])]);
    let expected = Err(H3Error::DecompressionFailed.into());
    assert_eq!(read(&undecodable), expected);
}

#[test]
fn a_response_carries_the_fields_every_http_version_sends() {
    let sent = |response| {
        let sent = encode_response(response).unwrap();
        let frames = frames_in(&sent);
        let (kind, section) = &frames[0];
        assert_eq!(*kind, FRAME_HEADERS);
        let mut fields = Fields::default();
        qpack::decode(section, &mut fields, |_| true).unwrap();
        let content = frames.get(1).map(|(kind, content)| {
            assert_eq!(*kind, FRAME_DATA);
            content.to_vec()
        });
        (fields, content)
    };
    // The DATA frame's length takes one, two and four bytes.
    for wire in [&b"\x12\x34"[..], &[0x5a; 300], &[0xa5; 20_000]] {
        let (fields, content) = sent(AppResponse::Dns { wire, max_age: 137 });
        let expected: [(&[u8], &[u8]); 3] = [
            (b":status", b"200"),
            (b"content-type", b"application/dns-message"),
            (b"cache-control", b"private, max-age=137"),
        ];
        assert!(fields.iter().eq(expected), "{fields:?}");
        assert_eq!(content.as_deref(), Some(wire));
    }
    let (fields, content) = sent(AppResponse::Status("405"));
    let expected: [(&[u8], &[u8]); 2] = [(b":status", b"405"), (b"allow", b"GET, POST")];
    assert!(fields.iter().eq(expected), "{fields:?}");
    assert_eq!(content, None);
    let (fields, content) = sent(AppResponse::Status("404"));
    assert!(fields.iter().eq([(&b":status"[..], &b"404"[..])]));
    assert_eq!(content, None);
    assert_eq!(encode_response(AppResponse::Reset), None);
}
