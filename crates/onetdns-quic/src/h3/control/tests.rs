use super::*;
use crate::h3::PEER_UNI_STREAMS;

#[test]
fn closed_unknown_uni_streams_do_not_exhaust_connection_state() {
    let mut control = Control::new(Role::Server);
    let mut stream_type = Vec::new();
    varint::write(&mut stream_type, 0x21);

    for id in (0..64).map(|n| (n << 2) | 2) {
        assert_eq!(control.on_uni(id, &stream_type, true), Ok(()));
        assert!(control.uni_in.is_empty());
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
        assert!(control.uni_in.is_empty());
    }
}

#[test]
fn resetting_critical_uni_stream_is_rejected() {
    for stream_type in [UNI_CONTROL, UNI_QPACK_ENCODER, UNI_QPACK_DECODER] {
        let mut control = Control::new(Role::Server);
        let mut data = Vec::new();
        varint::write(&mut data, stream_type);
        assert_eq!(control.on_uni(2, &data, false), Ok(()));
        assert_eq!(control.on_reset(2), Err(H3Error::ClosedCriticalStream));
        assert!(control.uni_in.is_empty());
    }

    let mut control = Control::new(Role::Server);
    assert_eq!(control.on_reset(2), Ok(()));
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
        control.on_uni(2, &control_bytes(FRAME_SETTINGS, &our_settings()), false),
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
fn control_frames_that_arrive_a_byte_at_a_time_are_read_once() {
    let mut stream = control_bytes(FRAME_SETTINGS, &our_settings());
    for goaway in [8, 4] {
        let mut id = Vec::new();
        varint::write(&mut id, goaway);
        encode_frame(&mut stream, FRAME_GOAWAY, &id);
    }
    let mut control = Control::new(Role::Client);
    for byte in stream {
        assert_eq!(control.on_uni(3, &[byte], false), Ok(()));
    }
    assert_eq!(control.peer.goaway, Some(4));
}

#[test]
fn settings_reject_duplicate_ids_and_truncated_values() {
    let mut duplicate = Vec::new();
    for value in [1, 2] {
        varint::write(&mut duplicate, SETTINGS_MAX_FIELD_SECTION_SIZE);
        varint::write(&mut duplicate, value);
    }
    let mut control = Control::new(Role::Server);
    assert_eq!(
        control.on_uni(2, &control_bytes(FRAME_SETTINGS, &duplicate), false),
        Err(H3Error::SettingsError)
    );

    let mut truncated = Vec::new();
    varint::write(&mut truncated, SETTINGS_MAX_FIELD_SECTION_SIZE);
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
        let mut data = control_bytes(FRAME_SETTINGS, &our_settings());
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
    let cases: [(Role, Vec<(u64, Vec<u8>)>, Result<(), H3Error>); 11] = [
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
        let mut data = control_bytes(FRAME_SETTINGS, &our_settings());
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

    let mut control = Control::new(Role::Server);
    assert_eq!(
        control.on_uni(2, &vec![0x21; MAX_H3_UNI_BUFFER + 1], false),
        Err(H3Error::ExcessiveLoad)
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
/// The QPACK settings are left out, so they keep their default of zero.
fn settings_advertise_only_the_field_section_limit() {
    let mut expected = Vec::new();
    varint::write(&mut expected, SETTINGS_MAX_FIELD_SECTION_SIZE);
    varint::write(&mut expected, qpack::MAX_FIELD_SECTION as u64);
    assert_eq!(our_settings(), expected);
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
    assert_eq!(control.uni_in.len() as u64, PEER_UNI_STREAMS);
    let grown = control.retained_payload_bytes() - before;
    assert!(
        kept <= grown,
        "열린 단방향 스트림이 {kept} 바이트를 쥐었는데 {grown} 바이트만 셌다"
    );
}
