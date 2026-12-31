use super::*;

#[test]
fn a_frame_header_is_read_only_whole() {
    let mut frame = Vec::new();
    encode_frame(&mut frame, FRAME_HEADERS, &[7; 300]);
    let start = frame.len() - 300;
    assert_eq!(start, frame_header_len(FRAME_HEADERS, 300));
    for cut in 0..frame.len() {
        let expected = (cut >= start).then_some((FRAME_HEADERS, 300, start));
        assert_eq!(frame_header(&frame[..cut]), expected, "{cut} 바이트");
    }
}
