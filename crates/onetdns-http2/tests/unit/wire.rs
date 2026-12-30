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
