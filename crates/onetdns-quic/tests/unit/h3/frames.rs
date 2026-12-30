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
