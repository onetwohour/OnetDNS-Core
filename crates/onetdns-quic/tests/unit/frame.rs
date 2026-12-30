use super::*;
use crate::testing::parse_frames;

fn roundtrip(f: Frame) {
    let mut buf = Vec::new();
    encode(&mut buf, &f);
    assert_eq!(encoded_len(&f), buf.len(), "{f:?} 의 길이를 잘못 셉니다");
    let parsed = parse_frames(&buf).unwrap();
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
        cid: Cid::new(&[0x5a; 20]).unwrap(),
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
    assert!(parse_frames(&frame_with(8, 16)).is_some());
    assert!(parse_frames(&frame_with(0, 16)).is_none(), "길이 0 식별자");
    assert!(
        parse_frames(&frame_with(21, 16)).is_none(),
        "20 바이트를 넘는 식별자"
    );
    assert!(
        parse_frames(&frame_with(8, 15)).is_none(),
        "잘린 재설정 토큰"
    );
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
    let fs = parse_frames(&buf).unwrap();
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
    assert!(parse_frames(&[0x3f]).is_none());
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
    assert_eq!(parse_frames(&one).unwrap().len(), 1);
    assert!(parse_frames(&claimed).is_none());
    assert!(
        onetdns_core::test_alloc::peak(|| parse_frames(&claimed))
            <= onetdns_core::test_alloc::peak(|| parse_frames(&one))
    );

    let mut bad_cid = Vec::new();
    varint::write(&mut bad_cid, ftype::NEW_CONNECTION_ID);
    varint::write(&mut bad_cid, 1);
    varint::write(&mut bad_cid, 2);
    bad_cid.push(0);
    bad_cid.extend_from_slice(&[0; 16]);
    assert!(parse_frames(&bad_cid).is_none());

    assert!(parse_frames(&[ftype::NEW_TOKEN as u8, 0]).is_none());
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
    assert!(parse_frames(&crypto).is_none());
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
        let _ = parse_frames(&v);
        let _ = crate::varint::read(&v);
        let _ = crate::qpack::decode(&v, &mut fields, |_| true);
        let _ = crate::h3::parse_frames(&v);
        let _ = crate::params::TransportParams::decode(&v);
    }
}
