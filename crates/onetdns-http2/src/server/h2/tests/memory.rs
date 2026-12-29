use super::*;
use crate::server::HttpReply;

/// Checks that the share pays for exactly what the connection holds.
fn assert_paid<H>(conn: &Connection<'_, H>) {
    let paid = |st: &StreamState| {
        assert_eq!(st.paid, st.held(), "치른 몫이 버퍼와 어긋났습니다");
        st.paid
    };
    let streams: usize = conn.streams.values().map(paid).sum();
    let pending: usize = conn.pending.values().map(|p| p.body.capacity()).sum();
    let held = streams + paid(&conn.spare) + conn.cont_block.capacity() + pending;
    assert_eq!(conn.paid.held(), held, "몫이 연결이 쥔 버퍼와 어긋났습니다");
}

/// Sends `body` as the whole request on a new stream `sid` and returns the frames that answered.
fn request(conn: &mut Connection<'_, Echo>, sid: u32, body: &[u8]) -> Vec<(u8, u32, Vec<u8>)> {
    let block = doh_post_header_block();
    drive(conn, frame_type::HEADERS, flags::END_HEADERS, sid, &block);
    drive(conn, frame_type::DATA, flags::END_STREAM, sid, body)
}

/// The RST_STREAM frames among `frames`: stream and code.
fn stream_resets(frames: &[(u8, u32, Vec<u8>)]) -> Vec<(u32, u32)> {
    frames
        .iter()
        .filter(|(kind, ..)| *kind == frame_type::RST_STREAM)
        .map(|(_, sid, payload)| (*sid, u32::from_be_bytes(payload[..4].try_into().unwrap())))
        .collect()
}

#[test]
fn a_header_block_the_share_cannot_pay_for_ends_the_connection() {
    let limit = 4 * DEFAULT_MAX_FRAME;
    let mut conn = driven_within(limit);
    drive(
        &mut conn,
        frame_type::HEADERS,
        0,
        1,
        &doh_post_header_block(),
    );
    let chunk = vec![0u8; DEFAULT_MAX_FRAME];
    let h = FrameHeader {
        length: chunk.len() as u32,
        frame_type: frame_type::CONTINUATION,
        flags: 0,
        stream_id: 1,
    };
    let mut out = Vec::new();
    let mut taken = 0;
    while conn.frame(&mut out, h, &chunk).is_ok() {
        taken += chunk.len();
        assert!(taken <= limit, "몫을 넘겨 {taken}바이트를 모았습니다");
    }
    let goaway = out.len() - 8;
    assert_eq!(out[3], frame_type::GOAWAY, "GOAWAY 없이 연결을 끝냈습니다");
    assert_eq!(
        out[goaway + 4..],
        error_code::COMPRESSION_ERROR.to_be_bytes()
    );
    assert_paid(&conn);
}

#[test]
fn the_share_follows_the_streams() {
    let mut conn = driven();
    let block = doh_post_header_block();
    for sid in [1, 3, 5, 7] {
        drive(
            &mut conn,
            frame_type::HEADERS,
            flags::END_HEADERS,
            sid,
            &block,
        );
        drive(&mut conn, frame_type::DATA, 0, sid, b"part");
        assert_paid(&conn);
    }
    let cancel = error_code::CANCEL.to_be_bytes();
    drive(&mut conn, frame_type::RST_STREAM, 0, 1, &cancel);
    assert_paid(&conn);
    let whole = flags::END_HEADERS | flags::END_STREAM;
    let trailer = "t".repeat(1000);
    let trailers = hpack::encode_response(&[("x-trailer", trailer.as_str())]);
    drive(&mut conn, frame_type::HEADERS, whole, 1, &trailers);
    assert_paid(&conn);
    drive(&mut conn, frame_type::DATA, 0, 3, QUERY);
    drive(&mut conn, frame_type::HEADERS, whole, 3, &trailers);
    assert_paid(&conn);
    let malformed = hpack::encode_response(&[("connection", "close")]);
    drive(&mut conn, frame_type::HEADERS, whole, 5, &malformed);
    assert_paid(&conn);
    let (head, tail) = block.split_at(block.len() / 2);
    drive(&mut conn, frame_type::HEADERS, flags::END_STREAM, 9, head);
    drive(
        &mut conn,
        frame_type::CONTINUATION,
        flags::END_HEADERS,
        9,
        tail,
    );
    assert_paid(&conn);
    // Past the largest DNS message on the fourth frame.
    for _ in 0..4 {
        drive(&mut conn, frame_type::DATA, 0, 7, &[0; DEFAULT_MAX_FRAME]);
        assert_paid(&conn);
    }
    assert!(
        conn.streams.is_empty(),
        "대조군이 무효입니다. 스트림이 남았습니다"
    );
    assert_eq!(
        conn.paid.held(),
        conn.spare.held(),
        "끝난 스트림의 몫이 남았습니다"
    );
}

#[test]
fn answers_waiting_for_window_are_paid_for_until_sent() {
    let closed = initial_window(0);
    let first = |limit: usize| {
        let mut conn = driven_within(limit);
        drive(&mut conn, frame_type::SETTINGS, 0, 0, &closed);
        assert!(stream_resets(&request(&mut conn, 1, QUERY)).is_empty());
        conn
    };
    let waiting = first(usize::MAX).paid.held();
    let mut conn = first(waiting + QUERY.len() - 1);
    assert_eq!(
        stream_resets(&request(&mut conn, 3, QUERY)),
        [(3, error_code::CANCEL)],
        "치르지 못한 답을 기다리게 했습니다"
    );
    assert_paid(&conn);

    let cancel = error_code::CANCEL.to_be_bytes();
    drive(&mut conn, frame_type::RST_STREAM, 0, 1, &cancel);
    assert!(conn.pending.is_empty(), "끊은 스트림의 답이 남았습니다");
    assert!(
        stream_resets(&request(&mut conn, 5, QUERY)).is_empty(),
        "끊은 스트림의 답의 몫이 돌아오지 않았습니다"
    );

    let opened = initial_window(INITIAL_WINDOW as u32);
    drive(&mut conn, frame_type::SETTINGS, 0, 0, &opened);
    conn.flush(&mut Vec::new()).unwrap();
    assert!(conn.pending.is_empty(), "창이 열렸는데 답이 남았습니다");
    assert_eq!(conn.paid.held(), waiting - QUERY.len());
    drive(&mut conn, frame_type::SETTINGS, 0, 0, &closed);
    assert!(
        stream_resets(&request(&mut conn, 7, QUERY)).is_empty(),
        "보낸 답의 몫이 돌아오지 않았습니다"
    );
    assert_paid(&conn);
}

#[test]
fn an_overspent_budget_takes_a_finished_streams_buffers_back() {
    let budget = Arc::new(Budget::new(3 * DEFAULT_MAX_FRAME));
    let echo: Echo = |query, _| answer(query.to_vec());
    let paid = Share::new(Arc::clone(&budget));
    let mut conn = Connection::new("/dns-query", echo, None, None, None, paid);
    let block = doh_post_header_block();
    drive(
        &mut conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        1,
        &block,
    );
    for _ in 0..2 {
        drive(&mut conn, frame_type::DATA, 0, 1, &[0; DEFAULT_MAX_FRAME]);
    }
    let other = Share::new(budget);
    assert!(other.resize(0, 3 * DEFAULT_MAX_FRAME / 2));
    assert!(
        !conn.paid.fits(),
        "대조군이 무효입니다. 예산이 넘치지 않았습니다"
    );
    let answered = drive(&mut conn, frame_type::DATA, flags::END_STREAM, 1, &[]);
    assert!(stream_resets(&answered).is_empty(), "{answered:?}");
    assert_eq!(
        conn.spare.held(),
        0,
        "넘친 예산에 끝난 스트림의 버퍼를 돌려주지 않았습니다"
    );
    assert_paid(&conn);
}

#[test]
fn request_bodies_are_bounded_by_their_type_and_paid_for() {
    let mut conn = driven();
    let block = doh_post_header_block();
    drive(
        &mut conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        1,
        &block,
    );
    let frame = [0; DEFAULT_MAX_FRAME];
    let last = MAX_DNS_MESSAGE - 3 * DEFAULT_MAX_FRAME;
    for len in [
        DEFAULT_MAX_FRAME,
        DEFAULT_MAX_FRAME,
        DEFAULT_MAX_FRAME,
        last,
    ] {
        let sent = drive(&mut conn, frame_type::DATA, 0, 1, &frame[..len]);
        assert!(window_updates(&sent).len() == sent.len(), "{sent:?}");
    }
    let sent = drive(&mut conn, frame_type::DATA, 0, 1, &[0]);
    let head = sent.iter().find(|(kind, ..)| *kind == frame_type::HEADERS);
    let head = Decoder::new(4096).decoded(&head.unwrap().2).unwrap();
    assert_eq!(head.get(b":status"), Some(&b"413"[..]));
    assert_eq!(stream_resets(&sent), [(1, error_code::NO_ERROR)]);
    assert_paid(&conn);

    let mut conn = driven_within(DEFAULT_MAX_FRAME / 2);
    drive(
        &mut conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        1,
        &block,
    );
    let refused = drive(&mut conn, frame_type::DATA, 0, 1, &frame);
    assert_eq!(stream_resets(&refused), [(1, error_code::REFUSED_STREAM)]);
    assert_paid(&conn);
    let answered = request(&mut conn, 3, QUERY);
    assert!(stream_resets(&answered).is_empty(), "{answered:?}");

    let unbounded = hpack::encode_response(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", "/dns-query"),
        ("content-type", "message/ohttp-req"),
    ]);
    let mut conn = driven();
    drive(
        &mut conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        1,
        &unbounded,
    );
    for _ in 0..4 {
        drive(&mut conn, frame_type::DATA, 0, 1, &frame);
    }
    let sent = drive(&mut conn, frame_type::DATA, flags::END_STREAM, 1, &frame);
    let head = sent.iter().find(|(kind, ..)| *kind == frame_type::HEADERS);
    let head = Decoder::new(4096).decoded(&head.unwrap().2).unwrap();
    assert_eq!(
        head.get(b":status"),
        Some(&b"415"[..]),
        "대조군이 무효입니다. 게이트웨이 없이 OHTTP 요청을 끝까지 받지 않았습니다"
    );
    assert!(
        conn.spare.body.capacity() <= MAX_DNS_MESSAGE,
        "DNS 메시지보다 큰 본문 버퍼를 다음 스트림에 남겼습니다"
    );
    assert_paid(&conn);
}

/// Repeats a dynamic table entry, which `insert` adds first, to decode far larger than sent.
fn bulky_header_block(insert: bool) -> Vec<u8> {
    const NAME: &[u8] = b"x-pad";
    const VALUE_LEN: usize = 4000;
    let mut block = doh_post_header_block();
    let mut copies = 8;
    if insert {
        block.push(0x40);
        hpack::encode_int(&mut block, NAME.len() as u64, 7, 0);
        block.extend_from_slice(NAME);
        hpack::encode_int(&mut block, VALUE_LEN as u64, 7, 0);
        block.resize(block.len() + VALUE_LEN, b'a');
        copies -= 1;
    }
    // Index 62 is the newest dynamic table entry.
    block.extend(std::iter::repeat_n(0xbe, copies));
    block
}

#[test]
/// The refused list still updates the HPACK table.
fn header_lists_the_share_cannot_pay_for_are_refused() {
    let mut conn = driven_within(16 * 1024);
    let refused = drive(
        &mut conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        1,
        &bulky_header_block(true),
    );
    assert_eq!(stream_resets(&refused), [(1, error_code::REFUSED_STREAM)]);
    assert_paid(&conn);
    let mut block = doh_post_header_block();
    block.push(0xbe);
    drive(
        &mut conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        3,
        &block,
    );
    let answered = drive(&mut conn, frame_type::DATA, flags::END_STREAM, 3, QUERY);
    assert!(
        answered
            .iter()
            .any(|(kind, _, payload)| *kind == frame_type::DATA && payload == QUERY),
        "{answered:?}"
    );
}

#[test]
/// REFUSED_STREAM tells the client nothing was done, so a request the handler acted on gets
/// another code: the client would send it again.
fn answers_the_share_cannot_hold_are_refused() {
    let mut conn = idle_connection(0);
    conn.send_stream_windows.insert(1, 1);
    let mut output = Vec::new();
    let answer = AppResponse::Dns(DohAnswer {
        body: vec![1],
        max_age: 0,
    });
    conn.queue_response(&mut output, 1, answer, false, true)
        .unwrap();
    let mut wire = std::io::Cursor::new(output);
    let (header, _) = read_frame(&mut wire).unwrap();
    assert_eq!(header.frame_type, frame_type::HEADERS);
    let (header, _) = read_frame(&mut wire).unwrap();
    assert_eq!(
        header.frame_type,
        frame_type::DATA,
        "창 안의 답을 막았습니다"
    );

    for (handled, code) in [
        (true, error_code::CANCEL),
        (false, error_code::REFUSED_STREAM),
    ] {
        let mut conn = idle_connection(0);
        conn.send_stream_windows.insert(3, 0);
        let mut output = Vec::new();
        let answer = AppResponse::Dns(DohAnswer {
            body: vec![1],
            max_age: 0,
        });
        conn.queue_response(&mut output, 3, answer, false, handled)
            .unwrap();
        assert!(!conn.pending.contains_key(&3));
        assert!(!conn.send_stream_windows.contains_key(&3));

        let mut wire = std::io::Cursor::new(output);
        let (header, payload) = read_frame(&mut wire).unwrap();
        assert_eq!(header.frame_type, frame_type::RST_STREAM);
        assert_eq!(header.stream_id, 3);
        assert_eq!(payload, code.to_be_bytes(), "handled={handled}");
    }
}

#[test]
fn a_body_longer_than_a_dns_message_is_paid_for_within_the_windows() {
    let first_frame = |limit, length| {
        let mut conn = idle_connection(limit);
        conn.send_stream_windows.insert(1, MAX_WINDOW);
        conn.send_conn_window = MAX_WINDOW;
        let mut output = Vec::new();
        let reply = AppResponse::Http(HttpReply::ohttp_response(vec![1; length]));
        conn.queue_response(&mut output, 1, reply, false, true)
            .unwrap();
        assert_eq!(conn.paid.held(), 0, "보낸 답의 몫이 남았습니다");
        FrameHeader::parse(&output).unwrap().frame_type
    };
    let longer = MAX_DNS_MESSAGE + 1;
    assert_eq!(first_frame(0, MAX_DNS_MESSAGE), frame_type::HEADERS);
    assert_eq!(first_frame(longer, longer), frame_type::HEADERS);
    assert_eq!(first_frame(0, longer), frame_type::RST_STREAM);
}
