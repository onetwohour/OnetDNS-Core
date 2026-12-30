use super::*;
use crate::hpack;

fn owned_headers(headers: &[(&[u8], &[u8])]) -> Fields {
    headers.iter().copied().collect()
}

/// The head the client reads in `headers`, if it takes it.
fn response_metadata(headers: &Fields, payload: Payload) -> Option<ResponseHead> {
    let mut head = ResponseHead::new(payload.response_type);
    let valid = headers.iter().all(|(name, value)| head.field(name, value));
    final_status(&head, payload).filter(|_| valid).map(|_| head)
}

/// The status and content length `response_metadata` reads.
fn status_and_length(headers: &Fields, payload: Payload) -> Option<(u16, Option<usize>)> {
    response_metadata(headers, payload).and_then(|head| Some((head.status()?, head.length())))
}

/// The body a 200 response ends with, from no HTTP cache.
fn fresh(body: &[u8]) -> H2Response {
    H2Response::Body {
        body: body.to_vec(),
        age: 0,
    }
}

/// Type, flags, stream and payload.
type Frame = (u8, u8, u32, Vec<u8>);

/// The frames in `bytes`.
fn frames(mut bytes: &[u8]) -> Vec<Frame> {
    let mut frames = Vec::new();
    while let Some(header) = FrameHeader::parse(bytes) {
        let (frame, rest) = bytes.split_at(FRAME_HEADER_LEN + header.length as usize);
        let payload = frame[FRAME_HEADER_LEN..].to_vec();
        frames.push((header.frame_type, header.flags, header.stream_id, payload));
        bytes = rest;
    }
    frames
}

/// Hands `conn` one frame and returns the responses it ended.
fn feed(
    conn: &mut H2Connection,
    kind: u8,
    frame_flags: u8,
    stream: u32,
    payload: &[u8],
) -> Result<Vec<(u32, H2Response)>, H2Error> {
    let header = FrameHeader::new(kind, frame_flags, stream, payload.len() as u32);
    let mut ended = Vec::new();
    conn.receive(header, payload, |stream, response| {
        ended.push((stream, response))
    })?;
    Ok(ended)
}

/// A connection that took the server's SETTINGS, with `values`, and sent what it had queued.
fn connected(values: &[(u16, u32)]) -> H2Connection {
    let mut conn = H2Connection::new();
    let payload: Vec<u8> = values
        .iter()
        .flat_map(|&(id, value)| [&id.to_be_bytes()[..], &value.to_be_bytes()[..]].concat())
        .collect();
    feed(&mut conn, frame_type::SETTINGS, 0, 0, &payload).unwrap();
    conn.output().clear();
    conn
}

fn query(conn: &mut H2Connection) -> u32 {
    conn.query("dns.test", "/dns-query", b"query").unwrap()
}

fn head(status: &str) -> Vec<u8> {
    hpack::encode_response(&[
        (":status", status),
        ("content-type", "application/dns-message"),
    ])
}

/// Answers `stream` with `body` and returns the responses that ended.
fn answer(conn: &mut H2Connection, stream: u32, body: &[u8]) -> Vec<(u32, H2Response)> {
    respond(conn, stream, flags::END_STREAM, body)
}

fn respond(
    conn: &mut H2Connection,
    stream: u32,
    data_flags: u8,
    body: &[u8],
) -> Vec<(u32, H2Response)> {
    let ended = feed(
        conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        stream,
        &head("200"),
    )
    .unwrap();
    assert!(ended.is_empty());
    feed(conn, frame_type::DATA, data_flags, stream, body).unwrap()
}

fn goaway(last_stream: u32) -> Vec<u8> {
    [
        last_stream.to_be_bytes(),
        error_code::NO_ERROR.to_be_bytes(),
    ]
    .concat()
}

#[test]
fn response_heads_that_break_a_rule_are_rejected() {
    let duplicate: [(&[u8], &[u8]); 3] = [
        (b":status", b"200"),
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
    ];
    assert!(response_metadata(&owned_headers(&duplicate), DNS).is_none());

    let late_status = owned_headers(&[
        (b"content-type", b"application/dns-message"),
        (b":status", b"200"),
    ]);
    assert!(response_metadata(&late_status, DNS).is_none());

    let two_lengths = owned_headers(&[
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", b"3"),
        (b"content-length", b"4"),
    ]);
    assert!(response_metadata(&two_lengths, DNS).is_none());

    let bad_type: [(&[u8], &[u8]); 2] = [(b":status", b"200"), (b"content-type", b"text/plain")];
    assert!(response_metadata(&owned_headers(&bad_type), DNS).is_none());

    let two_types = owned_headers(&[
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
        (b"content-type", b"application/dns-message"),
    ]);
    assert!(response_metadata(&two_types, DNS).is_none());

    let oversized = (MAX_DNS_MESSAGE + 1).to_string();
    let oversized_headers = owned_headers(&[
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", oversized.as_bytes()),
    ]);
    assert!(response_metadata(&oversized_headers, DNS).is_none());
}

#[test]
/// An ODoH request takes back only its own media type, within the ObliviousDoHMessage cap.
fn oblivious_responses_carry_their_own_media_type() {
    let dns_typed = owned_headers(&[
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
    ]);
    assert!(response_metadata(&dns_typed, OBLIVIOUS).is_none());

    let largest = crate::server::MAX_ODOH_MESSAGE.to_string();
    let message = owned_headers(&[
        (b":status", b"200"),
        (b"content-type", b"application/oblivious-dns-message"),
        (b"content-length", largest.as_bytes()),
    ]);
    assert_eq!(
        status_and_length(&message, OBLIVIOUS),
        Some((200, Some(crate::server::MAX_ODOH_MESSAGE)))
    );
    assert!(
        response_metadata(&message, DNS).is_none(),
        "a DoH query must not take an ODoH message for an answer"
    );

    let encapsulated = owned_headers(&[
        (b":status", b"200"),
        (b"content-type", b"message/ohttp-res"),
    ]);
    assert_eq!(status_and_length(&encapsulated, OHTTP), Some((200, None)));
    let request_typed = owned_headers(&[
        (b":status", b"200"),
        (b"content-type", b"message/ohttp-req"),
    ]);
    assert!(
        response_metadata(&request_typed, OHTTP).is_none(),
        "a relay must not pass on a request as a response"
    );
}

#[test]
fn only_memory_bounds_an_encapsulated_response() {
    let mut conn = connected(&[]);
    conn.budget = Arc::new(Budget::new(usize::MAX));
    let stream = conn
        .request("relay.test", "/", Some(b"query"), OHTTP)
        .unwrap();
    let head = hpack::encode_response(&[(":status", "200"), ("content-type", "message/ohttp-res")]);
    feed(
        &mut conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        stream,
        &head,
    )
    .unwrap();
    let body = [7; 20 * DEFAULT_MAX_FRAME];
    for frame in body.chunks(DEFAULT_MAX_FRAME) {
        let ended = feed(&mut conn, frame_type::DATA, 0, stream, frame).unwrap();
        assert!(ended.is_empty());
        conn.output().clear();
    }
    let ended = feed(&mut conn, frame_type::DATA, flags::END_STREAM, stream, &[]).unwrap();
    assert!(ended == [(stream, fresh(&body))], "받은 본문과 다릅니다");
}

#[test]
fn a_body_past_its_announced_length_ends_the_connection() {
    for payload in [DNS, OHTTP] {
        let mut conn = connected(&[]);
        let stream = conn
            .request("dns.test", "/", Some(b"query"), payload)
            .unwrap();
        let head = hpack::encode_response(&[
            (":status", "200"),
            ("content-type", payload.response_type.unwrap()),
            ("content-length", "3"),
        ]);
        feed(
            &mut conn,
            frame_type::HEADERS,
            flags::END_HEADERS,
            stream,
            &head,
        )
        .unwrap();
        let past = feed(&mut conn, frame_type::DATA, 0, stream, b"four");
        assert!(matches!(past, Err(H2Error::Protocol)), "{past:?}");
    }
}

#[test]
fn a_response_without_room_ends_only_its_stream() {
    let mut conn = connected(&[]);
    let budget = Arc::new(Budget::new(200));
    conn.budget = budget.clone();
    let [gathered, refused, whole] = [(); 3].map(|()| query(&mut conn));
    conn.output().clear();
    assert!(respond(&mut conn, gathered, 0, &[1; 80]).is_empty());
    assert_eq!(budget.used(), 80);

    assert_eq!(
        respond(&mut conn, refused, 0, &[2; 130]),
        [(refused, H2Response::NoRoom)]
    );
    let cancel = error_code::CANCEL.to_be_bytes().to_vec();
    assert!(frames(conn.output()).contains(&(frame_type::RST_STREAM, 0, refused, cancel)));
    assert_eq!(
        answer(&mut conn, whole, &[3; 190]),
        [(whole, fresh(&[3; 190]))],
        "한 프레임에 다 온 답은 예산을 쓰지 않아야 합니다"
    );

    let rest = feed(
        &mut conn,
        frame_type::DATA,
        flags::END_STREAM,
        gathered,
        &[1; 10],
    );
    assert_eq!(rest.unwrap(), [(gathered, fresh(&[1; 90]))]);
    assert_eq!(budget.used(), 0, "끝난 응답의 몫이 남았습니다");
}

#[test]
/// Rejecting them would turn a status error into a protocol error.
fn error_status_is_not_judged_as_a_dns_answer() {
    let html = owned_headers(&[(b":status", b"404"), (b"content-type", b"text/html")]);
    assert_eq!(status_and_length(&html, DNS), Some((404, None)));

    let page_length = (MAX_DNS_MESSAGE + 1).to_string();
    let long_page = owned_headers(&[
        (b":status", b"404"),
        (b"content-type", b"text/html"),
        (b"content-length", page_length.as_bytes()),
    ]);
    assert_eq!(
        status_and_length(&long_page, DNS),
        Some((404, Some(MAX_DNS_MESSAGE + 1)))
    );

    let bare = owned_headers(&[(b":status", b"503")]);
    assert_eq!(status_and_length(&bare, DNS), Some((503, None)));
}

#[test]
/// RFC 8484 has a DoH client take the Age off the TTLs, so the answer must carry it up. Of
/// several, the largest counts; a malformed one is absent and an oversized one the largest.
fn the_age_of_a_cached_response_comes_with_it() {
    let age_of = |values: &[&[u8]]| {
        let mut headers: Vec<(&[u8], &[u8])> = vec![
            (b":status", b"200"),
            (b"content-type", b"application/dns-message"),
        ];
        headers.extend(values.iter().map(|value| (&b"age"[..], *value)));
        response_metadata(&owned_headers(&headers), DNS).map(|head| head.age())
    };
    assert_eq!(age_of(&[]), Some(0));
    assert_eq!(age_of(&[b"250"]), Some(250));
    assert_eq!(age_of(&[b"30", b"250", b"7"]), Some(250));
    assert_eq!(age_of(&[b"-5"]), Some(0));
    assert_eq!(age_of(&[b"99999999999"]), Some(u32::MAX));
}

#[test]
fn response_headers_reject_invalid_field_syntax() {
    let valid: [(&[u8], &[u8]); 2] = [
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
    ];
    for (name, value) in [
        (&b"bad\0name"[..], &b"value"[..]),
        (&b"x-test"[..], &b"bad\rvalue"[..]),
        (&b"x-test"[..], &b" leading"[..]),
        (&b"te"[..], &b"trailers"[..]),
    ] {
        let mut headers = owned_headers(&valid);
        headers.push(name, value);
        assert!(
            response_metadata(&headers, DNS).is_none(),
            "{name:?}: {value:?}"
        );
    }

    let mut bad_length = owned_headers(&valid);
    bad_length.push(b"content-length", b"+3");
    assert!(response_metadata(&bad_length, DNS).is_none());
}

#[test]
/// RFC 8484 asks for ID 0 so caches can share answers.
fn a_query_is_a_dns_message_post_with_id_zero() {
    let mut conn = connected(&[]);
    let stream = conn
        .query("dns.test", "/dns-query", &[0xab, 0xcd, 1, 2])
        .unwrap();
    assert_eq!(stream, 1);
    let sent = frames(conn.output());
    let kinds: Vec<(u8, u8, u32)> = sent.iter().map(|f| (f.0, f.1, f.2)).collect();
    assert_eq!(
        kinds,
        [
            (frame_type::HEADERS, flags::END_HEADERS, 1),
            (frame_type::DATA, flags::END_STREAM, 1),
        ]
    );
    assert_eq!(sent[1].3, [0, 0, 1, 2]);
    let fields = Decoder::new(4096).decoded(&sent[0].3).unwrap();
    let expected: [(&[u8], &[u8]); 7] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"accept", b"application/dns-message"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", b"4"),
    ];
    assert!(fields.iter().eq(expected), "{fields:?}");
}

#[test]
fn responses_on_one_connection_end_in_any_order() {
    let mut conn = connected(&[]);
    let streams: Vec<u32> = (0..3).map(|_| query(&mut conn)).collect();
    assert_eq!(streams, [1, 3, 5]);
    for &stream in streams.iter().rev() {
        let body = stream.to_be_bytes();
        assert_eq!(answer(&mut conn, stream, &body), [(stream, fresh(&body))]);
    }
}

#[test]
/// A stream past the server's limit would be refused.
fn streams_open_only_as_far_as_the_server_allows() {
    let mut conn = H2Connection::new();
    for _ in 0..STREAMS_BEFORE_SETTINGS {
        query(&mut conn);
    }
    assert!(
        !conn.can_send(5),
        "서버의 SETTINGS 전에 한도를 넘겨 열었습니다"
    );
    assert!(matches!(
        conn.query("dns.test", "/dns-query", b"query"),
        Err(H2Error::Refused)
    ));

    let mut conn = connected(&[(settings::MAX_CONCURRENT_STREAMS, 1)]);
    let stream = query(&mut conn);
    assert!(!conn.can_send(5), "서버가 알린 한도를 넘겨 열었습니다");
    answer(&mut conn, stream, b"answer");
    assert!(
        conn.can_send(5),
        "끝난 스트림의 자리를 다시 쓰지 못했습니다"
    );
}

#[test]
/// A body past the window would break flow control.
fn a_body_goes_out_only_within_the_servers_windows() {
    let conn = connected(&[(settings::INITIAL_WINDOW_SIZE, 4)]);
    assert!(conn.can_send(4) && !conn.can_send(5));

    let mut conn = connected(&[]);
    let body = vec![1u8; 30_000];
    for _ in 0..2 {
        conn.query("dns.test", "/dns-query", &body).unwrap();
    }
    assert!(conn.can_send(5_535) && !conn.can_send(5_536));
    feed(
        &mut conn,
        frame_type::WINDOW_UPDATE,
        0,
        0,
        &1u32.to_be_bytes(),
    )
    .unwrap();
    assert!(
        conn.can_send(5_536),
        "서버가 돌려준 윈도우를 쓰지 못했습니다"
    );
    let past_largest = 0x7fff_ffffu32.to_be_bytes();
    assert!(matches!(
        feed(&mut conn, frame_type::WINDOW_UPDATE, 0, 0, &past_largest),
        Err(H2Error::Protocol)
    ));
}

#[test]
/// RFC 9113: the server answers the streams up to the one a GOAWAY names and processed none after
/// it, which can go to another connection.
fn goaway_refuses_only_the_streams_after_the_one_it_names() {
    let mut conn = connected(&[]);
    let [first, named, after] = [(); 3].map(|()| query(&mut conn));
    let ended = feed(&mut conn, frame_type::GOAWAY, 0, 0, &goaway(named)).unwrap();
    assert_eq!(ended, [(after, H2Response::Refused)]);
    assert!(conn.is_going_away() && !conn.can_send(0));
    for stream in [first, named] {
        assert_eq!(
            answer(&mut conn, stream, b"answer"),
            [(stream, fresh(b"answer"))]
        );
    }
}

#[test]
/// A reset ends one request, not the connection.
fn a_reset_ends_only_its_stream() {
    let mut conn = connected(&[]);
    let [refused, reset] = [(); 2].map(|()| query(&mut conn));
    let code = |code: u32| code.to_be_bytes();
    let refusal = code(error_code::REFUSED_STREAM);
    let ended = feed(&mut conn, frame_type::RST_STREAM, 0, refused, &refusal).unwrap();
    assert_eq!(ended, [(refused, H2Response::Refused)]);
    let internal = code(error_code::INTERNAL_ERROR);
    let ended = feed(&mut conn, frame_type::RST_STREAM, 0, reset, &internal).unwrap();
    assert_eq!(ended, [(reset, H2Response::Reset)]);
    assert!(conn.can_send(5));
}

#[test]
/// RFC 9113: a stream in the idle state takes no frame but HEADERS from its opener and PRIORITY.
fn frames_for_streams_never_opened_break_the_protocol() {
    let cases: [(u8, u32, Vec<u8>); 5] = [
        (frame_type::HEADERS, 3, head("200")),
        (frame_type::DATA, 3, b"answer".to_vec()),
        (frame_type::HEADERS, 2, head("200")),
        (
            frame_type::RST_STREAM,
            3,
            error_code::CANCEL.to_be_bytes().to_vec(),
        ),
        (frame_type::WINDOW_UPDATE, 3, 1u32.to_be_bytes().to_vec()),
    ];
    for (kind, stream, payload) in cases {
        let mut conn = connected(&[]);
        query(&mut conn);
        let received = feed(&mut conn, kind, flags::END_HEADERS, stream, &payload);
        assert!(
            matches!(received, Err(H2Error::Protocol)),
            "{kind} on {stream}: {received:?}"
        );
    }
}

#[test]
/// The server may send on a stream until it reads the reset. Its DATA still takes connection
/// window, however many streams were left since.
fn frames_for_a_stream_given_up_are_dropped_in_step() {
    let mut conn = connected(&[]);
    let left: Vec<u32> = (0..20).map(|_| query(&mut conn)).collect();
    conn.output().clear();
    for &stream in &left {
        conn.cancel(stream);
    }
    let resets: Vec<Frame> = frames(conn.output())
        .into_iter()
        .filter(|frame| frame.0 == frame_type::RST_STREAM)
        .collect();
    assert_eq!(resets.len(), left.len());
    conn.output().clear();

    let oldest = left[0];
    let late = feed(
        &mut conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        oldest,
        &head("200"),
    );
    assert!(late.unwrap().is_empty());
    let late = feed(
        &mut conn,
        frame_type::DATA,
        flags::END_STREAM,
        oldest,
        &[0; 100],
    );
    assert!(late.unwrap().is_empty());

    let next = query(&mut conn);
    let sent = frames(conn.output());
    assert_eq!(
        sent[0],
        (
            frame_type::WINDOW_UPDATE,
            0,
            0,
            100u32.to_be_bytes().to_vec()
        ),
        "버린 본문만큼 연결 윈도우를 돌려주지 않았습니다"
    );
    assert_eq!(
        answer(&mut conn, next, b"answer"),
        [(next, fresh(b"answer"))]
    );
}

#[test]
fn the_server_may_not_refer_to_a_dynamic_table() {
    let mut conn = connected(&[]);
    let stream = query(&mut conn);
    let mut block = head("200");
    block.extend_from_slice(&[0x40, 1, b'x', 1, b'y']);
    let indexed = feed(
        &mut conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        stream,
        &block,
    );
    assert!(indexed.unwrap().is_empty());
    let trailers = [0x80 | 62];
    let flags = flags::END_HEADERS | flags::END_STREAM;
    let referred = feed(&mut conn, frame_type::HEADERS, flags, stream, &trailers);
    assert!(
        matches!(referred, Err(H2Error::Protocol)),
        "남기지 않은 항목을 읽었습니다"
    );
}

#[test]
fn a_head_with_a_forbidden_field_ends_the_connection() {
    let mut conn = connected(&[]);
    let stream = query(&mut conn);
    let block = hpack::encode_response(&[
        (":status", "200"),
        ("content-type", "application/dns-message"),
        ("connection", "close"),
    ]);
    let flags = flags::END_HEADERS;
    let head = feed(&mut conn, frame_type::HEADERS, flags, stream, &block);
    assert!(
        matches!(head, Err(H2Error::Protocol)),
        "연결 전용 필드가 든 응답 헤드를 받았습니다"
    );
}

#[test]
/// While another response is awaited the server may need the window to finish it; with none, the
/// next request carries it.
fn the_window_owed_waits_for_the_next_request_only_when_nothing_is_awaited() {
    let mut conn = connected(&[]);
    let [first, second] = [(); 2].map(|()| query(&mut conn));
    conn.output().clear();
    answer(&mut conn, first, b"ten bytes!");
    assert_eq!(
        frames(conn.output()),
        [(
            frame_type::WINDOW_UPDATE,
            0,
            0,
            10u32.to_be_bytes().to_vec()
        )]
    );
    conn.output().clear();
    answer(&mut conn, second, b"answer");
    assert!(conn.output().is_empty());
    query(&mut conn);
    assert_eq!(
        frames(conn.output())[0],
        (frame_type::WINDOW_UPDATE, 0, 0, 6u32.to_be_bytes().to_vec())
    );
}

#[test]
/// Without the check a server could make this side hold any amount of unreturned window.
fn data_past_the_window_given_breaks_the_protocol() {
    let mut conn = connected(&[]);
    let stream = query(&mut conn);
    conn.output().clear();
    conn.cancel(stream);
    let frame = [0u8; DEFAULT_MAX_FRAME];
    for _ in 0..3 {
        feed(&mut conn, frame_type::DATA, 0, stream, &frame).unwrap();
    }
    assert!(matches!(
        feed(&mut conn, frame_type::DATA, 0, stream, &frame),
        Err(H2Error::Protocol)
    ));
}

#[test]
/// A request given up while the output still holds it is taken out whole, before the connection
/// preface goes too: the server never sees it, and its window comes back. One handed over is reset.
fn a_request_given_up_before_it_is_sent_never_goes() {
    let mut conn = H2Connection::new();
    let first = query(&mut conn);
    let second = query(&mut conn);
    let window = conn.send_window;
    conn.cancel(first);
    assert_eq!(conn.send_window, window + b"query".len() as i64);
    let out = std::mem::take(conn.output());
    let rest = out.strip_prefix(PREFACE).expect("연결 서문");
    let streams: Vec<u32> = frames(rest).iter().map(|frame| frame.2).collect();
    assert_eq!(
        streams,
        [0, second, second],
        "SETTINGS와 둘째 요청만 남아야 한다"
    );

    conn.cancel(second);
    let cancel = error_code::CANCEL.to_be_bytes().to_vec();
    assert_eq!(
        frames(conn.output()),
        [(frame_type::RST_STREAM, 0, second, cancel)]
    );
}

#[test]
fn a_probe_is_answered_by_its_own_acknowledgement() {
    let mut conn = connected(&[]);
    conn.ping();
    conn.ping();
    let pings = frames(conn.output());
    let [(frame_type::PING, 0, 0, first), (frame_type::PING, 0, 0, last)] = pings.as_slice() else {
        panic!("{pings:?}");
    };
    assert_ne!(first, last, "두 PING 이 같은 값을 실었습니다");
    assert!(conn.awaits_ping());
    feed(&mut conn, frame_type::PING, flags::ACK, 0, first).unwrap();
    assert!(conn.awaits_ping(), "앞선 PING 의 응답을 받아들였습니다");
    feed(&mut conn, frame_type::PING, flags::ACK, 0, last).unwrap();
    assert!(!conn.awaits_ping());

    conn.output().clear();
    feed(&mut conn, frame_type::PING, 0, 0, b"server!!").unwrap();
    assert_eq!(
        frames(conn.output()),
        [(frame_type::PING, flags::ACK, 0, b"server!!".to_vec())]
    );
}

#[test]
fn frames_split_across_reads_are_taken_whole() {
    let mut conn = H2Connection::new();
    let stream = query(&mut conn);
    let mut wire = Vec::new();
    write_frame(&mut wire, frame_type::SETTINGS, 0, 0, &[]);
    write_frame(
        &mut wire,
        frame_type::HEADERS,
        flags::END_HEADERS,
        stream,
        &head("200"),
    );
    write_frame(
        &mut wire,
        frame_type::DATA,
        flags::END_STREAM,
        stream,
        b"answer",
    );
    let (mut bytes, mut ended) = (Vec::new(), Vec::new());
    for byte in wire {
        bytes.push(byte);
        let taken = conn
            .receive_bytes(&bytes, |stream, response| ended.push((stream, response)))
            .unwrap();
        bytes.drain(..taken);
    }
    assert_eq!(ended, [(stream, fresh(b"answer"))]);
    assert!(bytes.is_empty());

    let oversized =
        FrameHeader::new(frame_type::DATA, 0, stream, DEFAULT_MAX_FRAME as u32 + 1).encode();
    assert!(
        matches!(
            conn.receive_bytes(&oversized, |_, _| {}),
            Err(H2Error::Protocol)
        ),
        "너무 긴 프레임을 본문이 오기 전에 거부하지 않았습니다"
    );
}

#[test]
fn stream_ids_never_wrap_into_the_reserved_bit() {
    let mut conn = connected(&[]);
    conn.next_id = MAX_STREAM_ID;
    assert_eq!(query(&mut conn), MAX_STREAM_ID);
    assert!(matches!(
        conn.query("dns.test", "/dns-query", b"query"),
        Err(H2Error::Refused)
    ));
}

#[test]
/// It would need CONTINUATION, which this side does not send. Nothing of it goes out, and the
/// window owed stays owed.
fn a_header_block_past_one_frame_is_not_sent() {
    let mut conn = connected(&[]);
    let stream = query(&mut conn);
    conn.output().clear();
    answer(&mut conn, stream, b"answer");
    // Huffman coding takes six bits for each.
    let path = "/".repeat(2 * DEFAULT_MAX_FRAME);
    assert!(matches!(
        conn.query("dns.test", &path, b"query"),
        Err(H2Error::Protocol)
    ));
    assert!(conn.output().is_empty());
    query(&mut conn);
    assert_eq!(frames(conn.output())[0].0, frame_type::WINDOW_UPDATE);
}
