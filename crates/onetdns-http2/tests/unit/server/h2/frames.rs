//! What single frames do to a connection.

use super::*;

/// A connection that has the headers of a query on stream 1 and waits for its body.
fn waiting() -> H2 {
    let mut conn = driven();
    let block = doh_post_header_block();
    drive(
        &mut conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        1,
        &block,
    );
    conn
}

fn setting(id: u16, value: u32) -> Vec<u8> {
    [&id.to_be_bytes()[..], &value.to_be_bytes()].concat()
}

#[test]
fn a_frame_that_breaks_the_protocol_ends_the_connection() {
    let (opening, whole) = (flags::END_HEADERS, flags::END_HEADERS | flags::END_STREAM);
    let block = doh_post_header_block();
    let trailers = hpack::encode_response(&[("x-checksum", "done")]);
    let most = i32::MAX.to_be_bytes();
    let size = settings::MAX_FRAME_SIZE;
    let refused: [(u8, u8, u32, &[u8]); 14] = [
        (frame_type::SETTINGS, 0, 0, &[0; 5]),
        (frame_type::SETTINGS, 0, 1, &[]),
        (frame_type::SETTINGS, flags::ACK, 0, &[0; 6]),
        (
            frame_type::SETTINGS,
            0,
            0,
            &setting(settings::ENABLE_PUSH, 2),
        ),
        (frame_type::SETTINGS, 0, 0, &initial_window(1 << 31)),
        (frame_type::SETTINGS, 0, 0, &setting(size, 16_383)),
        (frame_type::SETTINGS, 0, 0, &setting(size, 16_777_216)),
        (frame_type::RST_STREAM, 0, 1, &[0; 3]),
        (frame_type::PRIORITY, 0, 1, &[0; 4]),
        (frame_type::WINDOW_UPDATE, 0, 0, &[0; 4]),
        (frame_type::WINDOW_UPDATE, 0, 0, &most),
        (frame_type::WINDOW_UPDATE, 0, 1, &most),
        (frame_type::HEADERS, whole, 2, &block),
        (frame_type::HEADERS, opening, 1, &trailers),
    ];
    let taken: [(u8, u8, u32, &[u8]); 7] = [
        (
            frame_type::SETTINGS,
            0,
            0,
            &setting(settings::ENABLE_PUSH, 1),
        ),
        (frame_type::SETTINGS, 0, 0, &setting(size, 16_384)),
        (frame_type::SETTINGS, 0, 0, &setting(size, 16_777_215)),
        (frame_type::RST_STREAM, 0, 1, &[0; 4]),
        (frame_type::PRIORITY, 0, 1, &[0; 5]),
        (frame_type::WINDOW_UPDATE, 0, 0, &[0x80, 0, 0, 1]),
        (frame_type::HEADERS, whole, 1, &trailers),
    ];
    for (frames, goes_on) in [(&refused[..], false), (&taken[..], true)] {
        for &(kind, flags, sid, payload) in frames {
            let flow = hand(&mut waiting(), &mut Vec::new(), kind, flags, sid, payload);
            assert_eq!(
                flow.is_ok(),
                goes_on,
                "{sid}번 스트림의 {kind}번 프레임: {payload:?}"
            );
        }
    }
}

#[test]
fn a_stream_window_past_the_most_ends_the_connection() {
    let mut conn = waiting();
    let to_the_most = (i32::MAX - INITIAL_WINDOW).to_be_bytes();
    drive(&mut conn, frame_type::WINDOW_UPDATE, 0, 1, &to_the_most);
    let wider = initial_window(INITIAL_WINDOW as u32 + 1);
    let flow = hand(
        &mut conn,
        &mut Vec::new(),
        frame_type::SETTINGS,
        0,
        0,
        &wider,
    );
    assert!(flow.is_err());
}

#[test]
fn an_answer_goes_out_in_frames_the_client_takes() {
    let wire = [7; 20_000];
    for (size, count) in [(16_384, 2), (20_000, 1)] {
        let mut conn = driven();
        let largest = setting(settings::MAX_FRAME_SIZE, size);
        drive(&mut conn, frame_type::SETTINGS, 0, 0, &largest);
        let answer = AppResponse::Dns {
            wire: &wire,
            max_age: 0,
        };
        let mut out = Vec::new();
        conn.respond(&mut out, stream(1, INITIAL_WINDOW), answer, false);
        let sent = frames_in(&out);
        let data = sent.iter().filter(|(kind, ..)| *kind == frame_type::DATA);
        assert_eq!(data.count(), count, "{size}바이트 프레임");
        assert_eq!(data_on(&sent, 1), wire);
    }
}

#[test]
fn only_a_preface_and_settings_open_a_connection() {
    let opening = |kind: u8, flags: u8, payload: &[u8]| {
        let mut input = frame::PREFACE.to_vec();
        write_frame(&mut input, kind, flags, 0, payload);
        input
    };
    let receive =
        |input: &[u8]| driven().receive(input, &mut echo(), Instant::now(), &mut Vec::new());
    let greeting = opening(frame_type::SETTINGS, 0, &[]);
    assert_eq!(receive(&greeting).unwrap(), (greeting.len(), Need::Input));
    for input in [
        opening(frame_type::SETTINGS, flags::ACK, &[]),
        opening(frame_type::PING, 0, &[0; 8]),
        b"GET / HTTP/1.1\r\n".to_vec(),
    ] {
        assert!(receive(&input).is_err(), "{input:?}");
    }
}

#[test]
fn padding_is_no_part_of_a_query() {
    let padded = [&[3][..], QUERY, &[0; 3]].concat();
    let ended = flags::END_STREAM | flags::PADDED;
    let answered = drive(&mut waiting(), frame_type::DATA, ended, 1, &padded);
    assert_eq!(data_on(&answered, 1), QUERY);
}

#[test]
fn a_refused_request_is_stopped_unless_it_has_ended() {
    let kind = ("content-type", "application/dns-message");
    let block = request_block("PUT", "/dns-query", &[kind]);
    let expected: [(&[u8], &[u8]); 2] =
        [(b":status", b"405"), (b"allow", ALLOWED_METHODS.as_bytes())];
    for (ended, stopped) in [
        (0, vec![(1, error_code::NO_ERROR)]),
        (flags::END_STREAM, vec![]),
    ] {
        let opening = flags::END_HEADERS | ended;
        let sent = drive(&mut driven(), frame_type::HEADERS, opening, 1, &block);
        let head = Decoder::new(4096).decoded(&sent[0].2).unwrap();
        assert_eq!(head, expected.into_iter().collect());
        assert_eq!(resets_in(&sent), stopped);
    }
}

#[test]
/// A 5xx instead would make the client ask again.
fn a_withheld_answer_ends_the_connection_without_a_word() {
    let mut input = frame::PREFACE.to_vec();
    write_frame(&mut input, frame_type::SETTINGS, 0, 0, &[]);
    let block = doh_post_header_block();
    write_frame(
        &mut input,
        frame_type::HEADERS,
        flags::END_HEADERS,
        1,
        &block,
    );
    write_frame(&mut input, frame_type::DATA, flags::END_STREAM, 1, QUERY);
    let mut site = TestServer::new("/dns-query", |_, _| Ok(None));
    let (mut conn, mut out) = (driven(), Vec::new());
    let received = conn.receive(&input, &mut site, Instant::now(), &mut out);
    assert_eq!(received.unwrap(), (input.len(), Need::End));
    conn.close(&mut out);
    let kinds: Vec<u8> = frames_in(&out).iter().map(|(kind, ..)| *kind).collect();
    assert_eq!(kinds, [frame_type::SETTINGS; 2]);
}
