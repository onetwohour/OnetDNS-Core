use super::*;
use crate::h3::PEER_UNI_STREAMS;

#[test]
fn closed_unknown_uni_streams_do_not_exhaust_connection_state() {
    let mut control = Control::new(Role::Server);
    let mut stream_type = Vec::new();
    varint::write(&mut stream_type, 0x21);

    for id in (0..64).map(|n| (n << 2) | 2) {
        assert_eq!(control.on_uni(id, &stream_type, true), Ok(()));
        assert!(control.others.is_empty());
    }
}

#[test]
fn closing_critical_uni_stream_is_rejected() {
    for stream_type in [UNI_CONTROL, UNI_QPACK_ENCODER, UNI_QPACK_DECODER] {
        let mut control = Control::new(Role::Server);
        let mut data = Vec::new();
        varint::write(&mut data, stream_type);
        assert_eq!(
            control.on_uni(2, &data, true),
            Err(H3Error::ClosedCriticalStream)
        );
        assert!(control.others.is_empty());
    }
}

#[test]
fn resetting_critical_uni_stream_is_rejected() {
    for stream_type in [UNI_CONTROL, UNI_QPACK_ENCODER, UNI_QPACK_DECODER] {
        let mut control = Control::new(Role::Server);
        let mut data = Vec::new();
        varint::write(&mut data, stream_type);
        assert_eq!(control.on_uni(2, &data, false), Ok(()));
        assert_eq!(control.on_end(2), Err(H3Error::ClosedCriticalStream));
        assert!(control.others.is_empty());
    }

    let mut control = Control::new(Role::Server);
    assert_eq!(control.on_end(2), Ok(()));
}

#[test]
fn duplicate_critical_uni_stream_is_rejected() {
    for stream_type in [UNI_CONTROL, UNI_QPACK_ENCODER, UNI_QPACK_DECODER] {
        let mut control = Control::new(Role::Server);
        let mut data = Vec::new();
        varint::write(&mut data, stream_type);

        assert_eq!(control.on_uni(2, &data, false), Ok(()));
        assert_eq!(control.on_uni(2, &[], false), Ok(()));
        assert_eq!(
            control.on_uni(6, &data, false),
            Err(H3Error::StreamCreation)
        );
    }
}

#[test]
fn a_stream_type_is_read_once_however_it_is_cut() {
    // Each value is written in eight bytes, and a type the data repeats would be read as a second
    // stream of its kind.
    let long = |stype: u64| (stype | 0xc0 << 56).to_be_bytes();
    for (stype, known) in [
        (UNI_CONTROL, true),
        (UNI_QPACK_ENCODER, true),
        (UNI_QPACK_DECODER, true),
        (0x21, false),
    ] {
        let mut control = Control::new(Role::Server);
        let (last, start) = long(stype)
            .split_last()
            .map(|(l, s)| (*l, s.to_vec()))
            .unwrap();
        for byte in start {
            assert_eq!(control.on_uni(2, &[byte], false), Ok(()));
            assert_eq!(control.others.len(), 1);
        }
        assert_eq!(control.on_uni(2, &[last], false), Ok(()));
        assert_eq!(control.others.is_empty(), known, "종류 {stype:#x}");
        assert_eq!(control.is_critical(2), known, "종류 {stype:#x}");
    }
}

#[test]
fn data_of_an_unknown_stream_is_not_read_as_another_type() {
    let mut control = Control::new(Role::Server);
    for data in [&[0x21, 0x01][..], &[0x01], &[0x00, 0x00]] {
        assert_eq!(control.on_uni(2, data, false), Ok(()));
    }
    assert_eq!(
        control.on_uni(6, &control_bytes(FRAME_SETTINGS, &[]), false),
        Ok(())
    );
    assert_eq!(control.on_end(2), Ok(()));
}

const MAX_FIELD_SECTION_SIZE: u64 = 0x06;

/// A SETTINGS payload with a known setting and an unknown one, each of two varints of more than a
/// byte.
fn settings() -> Vec<u8> {
    let mut payload = Vec::new();
    for value in [MAX_FIELD_SECTION_SIZE, 16_384, 0x1f * 7 + 0x21, 1 << 40] {
        varint::write(&mut payload, value);
    }
    payload
}

fn control_bytes(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    varint::write(&mut data, UNI_CONTROL);
    encode_frame(&mut data, frame_type, payload);
    data
}

#[test]
fn control_stream_requires_exactly_one_initial_settings_frame() {
    let mut control = Control::new(Role::Server);
    assert_eq!(
        control.on_uni(2, &control_bytes(0x21, &[]), false),
        Err(H3Error::MissingSettings)
    );

    let mut control = Control::new(Role::Server);
    assert_eq!(
        control.on_uni(2, &control_bytes(FRAME_SETTINGS, &settings()), false),
        Ok(())
    );
    let mut second = Vec::new();
    encode_frame(&mut second, FRAME_SETTINGS, &[]);
    assert_eq!(
        control.on_uni(2, &second, false),
        Err(H3Error::FrameUnexpected)
    );
}

#[test]
fn control_frames_are_read_once_however_they_are_cut() {
    let mut stream = control_bytes(FRAME_SETTINGS, &settings());
    encode_frame(&mut stream, 0x21, &[0x5a; 300]);
    for goaway in [8, 4] {
        let mut id = Vec::new();
        varint::write(&mut id, goaway);
        encode_frame(&mut stream, FRAME_GOAWAY, &id);
    }
    for piece in 1..=stream.len() {
        let mut control = Control::new(Role::Client);
        for part in stream.chunks(piece) {
            assert_eq!(control.on_uni(3, part, false), Ok(()), "{piece} 바이트씩");
        }
        assert_eq!(control.peer.goaway, Some(4), "{piece} 바이트씩");
    }
}

#[test]
fn settings_reject_repeated_known_ids_and_truncated_values() {
    let settings_of = |pairs: &[(u64, u64)]| {
        let mut payload = Vec::new();
        for &(id, value) in pairs {
            varint::write(&mut payload, id);
            varint::write(&mut payload, value);
        }
        Control::new(Role::Server).on_uni(2, &control_bytes(FRAME_SETTINGS, &payload), false)
    };
    for known in [0x01, MAX_FIELD_SECTION_SIZE, 0x07] {
        assert_eq!(
            settings_of(&[(known, 1), (known, 2)]),
            Err(H3Error::SettingsError),
            "겹친 설정 0x{known:x}"
        );
    }
    assert_eq!(
        settings_of(&[(0x01, 0), (MAX_FIELD_SECTION_SIZE, 0), (0x07, 0)]),
        Ok(())
    );
    assert_eq!(
        settings_of(&[(0x21, 1), (0x21, 2)]),
        Ok(()),
        "모르는 설정은 겹쳐도 무시합니다"
    );

    let mut cut_by_the_frame = control_bytes(FRAME_SETTINGS, &[0x06, 0x40]);
    cut_by_the_frame.push(0);
    assert_eq!(
        Control::new(Role::Server).on_uni(2, &cut_by_the_frame, false),
        Err(H3Error::FrameError),
        "프레임 끝에서 잘린 값을 다음 프레임에서 이어 읽었습니다"
    );

    let mut truncated = Vec::new();
    varint::write(&mut truncated, MAX_FIELD_SECTION_SIZE);
    let mut control = Control::new(Role::Server);
    assert_eq!(
        control.on_uni(2, &control_bytes(FRAME_SETTINGS, &truncated), false),
        Err(H3Error::FrameError)
    );

    for reserved in 0x02..=0x05 {
        let mut payload = Vec::new();
        varint::write(&mut payload, reserved);
        varint::write(&mut payload, 0);
        let mut control = Control::new(Role::Server);
        assert_eq!(
            control.on_uni(2, &control_bytes(FRAME_SETTINGS, &payload), false),
            Err(H3Error::SettingsError)
        );
    }
}

#[test]
/// This side never allows server push, so every CANCEL_PUSH is H3_ID_ERROR; only a client may
/// send MAX_PUSH_ID.
fn control_stream_rejects_frames_that_belong_elsewhere() {
    let cases: [(u64, Role, Result<(), H3Error>); 14] = [
        (FRAME_DATA, Role::Server, Err(H3Error::FrameUnexpected)),
        (FRAME_HEADERS, Role::Server, Err(H3Error::FrameUnexpected)),
        (
            FRAME_PUSH_PROMISE,
            Role::Client,
            Err(H3Error::FrameUnexpected),
        ),
        (0x02, Role::Server, Err(H3Error::FrameUnexpected)),
        (0x06, Role::Server, Err(H3Error::FrameUnexpected)),
        (0x08, Role::Client, Err(H3Error::FrameUnexpected)),
        (0x09, Role::Client, Err(H3Error::FrameUnexpected)),
        (FRAME_CANCEL_PUSH, Role::Server, Err(H3Error::IdError)),
        (FRAME_CANCEL_PUSH, Role::Client, Err(H3Error::IdError)),
        (
            FRAME_MAX_PUSH_ID,
            Role::Client,
            Err(H3Error::FrameUnexpected),
        ),
        (FRAME_MAX_PUSH_ID, Role::Server, Ok(())),
        (FRAME_GOAWAY, Role::Server, Ok(())),
        (FRAME_GOAWAY, Role::Client, Ok(())),
        (0x21, Role::Client, Ok(())),
    ];
    for (frame_type, role, expected) in cases {
        let mut control = Control::new(role);
        let mut data = control_bytes(FRAME_SETTINGS, &settings());
        encode_frame(&mut data, frame_type, &[0]);
        assert_eq!(
            control.on_uni(3, &data, false),
            expected,
            "제어 스트림의 프레임 0x{frame_type:x} ({role:?})"
        );
    }
}

#[test]
/// A server's GOAWAY carries only client-initiated bidirectional stream IDs. Neither frame may
/// go back on an earlier ID, and content longer or shorter than one value is a frame error.
fn control_frame_identifiers_follow_rfc_9114() {
    let id = |value: u64| {
        let mut out = Vec::new();
        varint::write(&mut out, value);
        out
    };
    let cases: [(Role, Vec<(u64, Vec<u8>)>, Result<(), H3Error>); 12] = [
        (
            Role::Client,
            vec![
                (FRAME_GOAWAY, id(8)),
                (FRAME_GOAWAY, id(8)),
                (FRAME_GOAWAY, id(4)),
            ],
            Ok(()),
        ),
        (
            Role::Client,
            vec![(FRAME_GOAWAY, id(6))],
            Err(H3Error::IdError),
        ),
        (
            Role::Client,
            vec![(FRAME_GOAWAY, id(4)), (FRAME_GOAWAY, id(8))],
            Err(H3Error::IdError),
        ),
        (
            Role::Server,
            vec![(FRAME_GOAWAY, id(7)), (FRAME_GOAWAY, id(3))],
            Ok(()),
        ),
        (
            Role::Server,
            vec![(FRAME_GOAWAY, id(3)), (FRAME_GOAWAY, id(7))],
            Err(H3Error::IdError),
        ),
        (
            Role::Server,
            vec![
                (FRAME_MAX_PUSH_ID, id(3)),
                (FRAME_MAX_PUSH_ID, id(3)),
                (FRAME_MAX_PUSH_ID, id(9)),
            ],
            Ok(()),
        ),
        (
            Role::Server,
            vec![(FRAME_MAX_PUSH_ID, id(9)), (FRAME_MAX_PUSH_ID, id(3))],
            Err(H3Error::IdError),
        ),
        (
            Role::Client,
            vec![(FRAME_GOAWAY, vec![])],
            Err(H3Error::FrameError),
        ),
        (
            Role::Client,
            vec![(FRAME_GOAWAY, vec![0, 0])],
            Err(H3Error::FrameError),
        ),
        (
            Role::Client,
            vec![(FRAME_GOAWAY, vec![0; 9])],
            Err(H3Error::FrameError),
        ),
        (
            Role::Server,
            vec![(FRAME_MAX_PUSH_ID, vec![0x40])],
            Err(H3Error::FrameError),
        ),
        (
            Role::Server,
            vec![(FRAME_CANCEL_PUSH, vec![0, 0])],
            Err(H3Error::FrameError),
        ),
    ];
    for (role, frames, expected) in cases {
        let mut data = control_bytes(FRAME_SETTINGS, &settings());
        for (frame_type, payload) in &frames {
            encode_frame(&mut data, *frame_type, payload);
        }
        let peer_control_stream = match role {
            Role::Client => 3,
            Role::Server => 2,
        };
        assert_eq!(
            Control::new(role).on_uni(peer_control_stream, &data, false),
            expected,
            "{role:?} 가 받은 제어 프레임 {frames:?}"
        );
    }
    let mut header_only = control_bytes(FRAME_SETTINGS, &settings());
    varint::write(&mut header_only, FRAME_GOAWAY);
    varint::write(&mut header_only, 9);
    assert_eq!(
        Control::new(Role::Client).on_uni(3, &header_only, false),
        Err(H3Error::FrameError),
        "값 하나보다 긴 프레임을 머리에서 거절하지 않았습니다"
    );
}

#[test]
/// A push stream cannot be opened toward a server, and for a client that allows no push its
/// push ID cannot exist.
fn uni_stream_errors_carry_their_rfc_codes() {
    let mut push = Vec::new();
    varint::write(&mut push, UNI_PUSH);
    assert_eq!(
        Control::new(Role::Server).on_uni(2, &push, false),
        Err(H3Error::StreamCreation)
    );
    assert_eq!(
        Control::new(Role::Client).on_uni(3, &push, false),
        Err(H3Error::IdError)
    );

    let mut bad_encoder = Vec::new();
    varint::write(&mut bad_encoder, UNI_QPACK_ENCODER);
    bad_encoder.push(0x00);
    assert_eq!(
        Control::new(Role::Server).on_uni(2, &bad_encoder, false),
        Err(H3Error::EncoderStream),
        "없는 항목을 복제하라는 지시"
    );

    let mut bad_decoder = Vec::new();
    varint::write(&mut bad_decoder, UNI_QPACK_DECODER);
    bad_decoder.push(0x00);
    assert_eq!(
        Control::new(Role::Server).on_uni(2, &bad_decoder, false),
        Err(H3Error::DecoderStream),
        "0 만큼 늘리라는 확인 지시"
    );
}

#[test]
/// A zero table capacity and Stream Cancellation are all a peer may send on its QPACK streams.
fn qpack_streams_take_what_a_peer_without_a_table_sends() {
    let mut control = Control::new(Role::Server);
    let mut encoder = Vec::new();
    varint::write(&mut encoder, UNI_QPACK_ENCODER);
    encoder.push(0x20);
    assert_eq!(control.on_uni(2, &encoder, false), Ok(()));
    let mut decoder = Vec::new();
    varint::write(&mut decoder, UNI_QPACK_DECODER);
    decoder.push(0x44);
    assert_eq!(control.on_uni(6, &decoder, false), Ok(()));
}

#[test]
fn what_a_peer_sends_on_its_streams_is_not_held() {
    let mut control = Control::new(Role::Server);
    let mut unknown_stream = Vec::new();
    varint::write(&mut unknown_stream, 0x21);
    assert_eq!(control.on_uni(6, &unknown_stream, false), Ok(()));
    let mut stream = control_bytes(FRAME_SETTINGS, &settings());
    varint::write(&mut stream, 0x21);
    varint::write(&mut stream, 1 << 20);
    assert_eq!(control.on_uni(2, &stream, false), Ok(()));
    let held = control.retained_payload_bytes();
    let piece = vec![0x5a; 1 << 16];
    let peak = onetdns_core::test_alloc::peak(|| {
        for _ in 0..16 {
            assert_eq!(control.on_uni(2, &piece, false), Ok(()));
            assert_eq!(control.on_uni(6, &piece, false), Ok(()));
        }
    });
    assert_eq!((peak, control.retained_payload_bytes()), (0, held));
    let mut goaway = Vec::new();
    encode_frame(&mut goaway, FRAME_GOAWAY, &[4]);
    assert_eq!(control.on_uni(2, &goaway, false), Ok(()));
    assert_eq!(control.peer.goaway, Some(4), "건너뛴 프레임 뒤의 프레임");
}

#[test]
/// What the peer's open unidirectional streams hold is no more than counted, the table they wait in
/// included.
fn open_uni_streams_hold_no_more_than_counted() {
    let mut control = Control::new(Role::Server);
    let before = control.retained_payload_bytes();
    let kept = onetdns_core::test_alloc::kept(|| {
        for id in (0..PEER_UNI_STREAMS).map(|n| (n << 2) | 2) {
            let mut data = Vec::new();
            varint::write(&mut data, 0x21);
            data.extend([0; 100]);
            assert_eq!(control.on_uni(id, &data, false), Ok(()));
        }
    });
    assert_eq!(control.others.len() as u64, PEER_UNI_STREAMS);
    let grown = control.retained_payload_bytes() - before;
    assert!(
        kept <= grown,
        "열린 단방향 스트림이 {kept} 바이트를 쥐었는데 {grown} 바이트만 셌다"
    );
}
