use super::*;

use crate::api::testing::masked_frame;

#[test]
fn websocket_accept_matches_rfc_example() {
    assert_eq!(
        websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
fn websocket_keys_must_encode_sixteen_bytes() {
    assert!(websocket_key_valid("dGhlIHNhbXBsZSBub25jZQ=="));
    for key in [
        "",
        "x",
        "dGhlIHNhbXBsZSBub25jZQ",
        "dGhlIHNhbXBsZSBub25jZR==",
        "dGhlIHNhbXBsZSBub25jZQ=x",
        "dGhlIHNhbXBsZSBub25j-Q==",
        "dGhlIHNhbXBsZSBub25jZSBh",
    ] {
        assert!(!websocket_key_valid(key), "{key}");
    }
}

#[test]
fn a_frame_is_read_once_all_of_it_has_arrived() {
    let frame = masked_frame(PING, &[b'p'; MAX_BROWSER_PAYLOAD]);
    for end in 0..frame.len() {
        let mut arrived = frame[..end].to_vec();
        assert_eq!(read_frame(&mut arrived), Ok(None), "{end}바이트");
        assert_eq!(
            arrived,
            &frame[..end],
            "아직 다 오지 않은 프레임을 바꿨습니다"
        );
    }
    let mut both = [frame.as_slice(), &masked_frame(TEXT, b"next")].concat();
    let read = read_frame(&mut both).unwrap().unwrap();
    assert_eq!(read.opcode, PING);
    assert_eq!(read.payload, [b'p'; MAX_BROWSER_PAYLOAD]);
    assert_eq!(read.len, frame.len());
    let next = read_frame(&mut both[frame.len()..]).unwrap().unwrap();
    assert_eq!((next.opcode, next.payload), (TEXT, b"next".as_slice()));
}

#[test]
/// A frame is refused by its first two bytes where they are enough, so none of an oversized one is
/// waited for.
fn frames_no_dashboard_sends_are_refused() {
    let headers: [(&str, [u8; 2]); 6] = [
        ("마스크가 없는 프레임", [0x81, 1]),
        ("조각", [0x01, 0x81]),
        ("이어지는 조각", [0x80, 0x81]),
        ("이진 메시지", [0x82, 0x81]),
        ("RSV 비트", [0xC1, 0x81]),
        ("긴 프레임", [0x81, 0x80 | 126]),
    ];
    for (case, mut header) in headers {
        assert_eq!(read_frame(&mut header), Err(InvalidFrame), "{case}");
    }
    let payloads: [(&str, u8, &[u8]); 4] = [
        ("UTF-8이 아닌 텍스트", TEXT, &[0xff]),
        ("한 바이트뿐인 닫기 이유", CLOSE, &[3]),
        ("쓸 수 없는 닫기 코드", CLOSE, &1005u16.to_be_bytes()),
        ("UTF-8이 아닌 닫기 이유", CLOSE, &[0x03, 0xE8, 0xff]),
    ];
    for (case, opcode, payload) in payloads {
        let mut frame = masked_frame(opcode, payload);
        assert_eq!(read_frame(&mut frame), Err(InvalidFrame), "{case}");
    }
    for payload in [&b""[..], &[0x03, 0xE8], &[0x03, 0xE8, b'o', b'k']] {
        let mut frame = masked_frame(CLOSE, payload);
        assert!(read_frame(&mut frame).is_ok_and(|frame| frame.is_some()));
    }
}

#[test]
fn a_server_frame_says_its_length_in_the_shortest_form() {
    for (length, header) in [
        (0, vec![0x81, 0]),
        (125, vec![0x81, 125]),
        (126, vec![0x81, 126, 0, 126]),
        (65_535, vec![0x81, 126, 0xff, 0xff]),
        (65_536, vec![0x81, 127, 0, 0, 0, 0, 0, 1, 0, 0]),
    ] {
        let mut out = b"before".to_vec();
        write_text(&mut out, &"x".repeat(length));
        let frame = out.strip_prefix(b"before").unwrap();
        assert_eq!(frame[..header.len()], header, "{length}바이트");
        assert_eq!(frame.len(), header.len() + length);
    }
    assert_eq!(close_frame(1001), [0x88, 2, 0x03, 0xE9]);
    assert!(is_close(&close_frame(1001)) && !is_close(b"") && !is_close(&[0x81, 0]));
}
