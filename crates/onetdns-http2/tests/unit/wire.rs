use super::*;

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
