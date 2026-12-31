use onetdns_core::memory::Buffer;
use onetdns_core::test_alloc;

use super::*;
use crate::HttpReply;

fn assert_paid(conn: &H2<()>) {
    let streams: usize = conn.streams.stages().map(Stage::held).sum();
    let block = conn.continued.as_ref();
    let held = streams + block.map_or(0, |begun| begun.block.capacity());
    assert_eq!(conn.paid.held(), held, "몫이 연결이 쥔 버퍼와 어긋났습니다");
}

fn request(conn: &mut H2<()>, sid: u32, body: &[u8]) -> Frames {
    let block = doh_post_header_block();
    drive(conn, frame_type::HEADERS, flags::END_HEADERS, sid, &block);
    drive(conn, frame_type::DATA, flags::END_STREAM, sid, body)
}

fn drive_beside(
    web: &FixedWeb,
    conn: &mut H2<()>,
    kind: u8,
    flags: u8,
    sid: u32,
    payload: &[u8],
) -> Frames {
    let h = FrameHeader {
        length: payload.len() as u32,
        frame_type: kind,
        flags,
        stream_id: sid,
    };
    let echo = |query: &[u8], _: Option<&str>| answer(query.to_vec());
    let mut site = TestServer::new("/dns-query", echo).web_by(web);
    let mut out = Vec::new();
    let flow = conn.frame_alone(&mut site, &mut out, h, payload);
    assert!(flow.unwrap().is_continue());
    frames_in(&out)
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
    while conn.frame_alone(&mut echo(), &mut out, h, &chunk).is_ok() {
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
    for _ in 0..4 {
        drive(&mut conn, frame_type::DATA, 0, 7, &[0; DEFAULT_MAX_FRAME]);
        assert_paid(&conn);
    }
    assert!(
        conn.streams.is_empty(),
        "대조군이 무효입니다. 스트림이 남았습니다"
    );
    assert_eq!(conn.paid.held(), 0, "끝난 스트림의 몫이 남았습니다");
}

#[test]
fn answers_waiting_for_window_are_paid_for_until_sent() {
    let closed = initial_window(0);
    let first = |limit: usize| {
        let mut conn = driven_within(limit);
        drive(&mut conn, frame_type::SETTINGS, 0, 0, &closed);
        assert!(resets_in(&request(&mut conn, 1, QUERY)).is_empty());
        conn
    };
    let waiting = first(usize::MAX).paid.held();
    let mut conn = first(waiting + QUERY.len() - 1);
    assert_eq!(
        resets_in(&request(&mut conn, 3, QUERY)),
        [(3, error_code::CANCEL)],
        "치르지 못한 답을 기다리게 했습니다"
    );
    assert_paid(&conn);

    let cancel = error_code::CANCEL.to_be_bytes();
    drive(&mut conn, frame_type::RST_STREAM, 0, 1, &cancel);
    assert!(conn.streams.is_empty(), "끊은 스트림의 답이 남았습니다");
    assert!(
        resets_in(&request(&mut conn, 5, QUERY)).is_empty(),
        "끊은 스트림의 답의 몫이 돌아오지 않았습니다"
    );

    let opened = initial_window(INITIAL_WINDOW as u32);
    drive(&mut conn, frame_type::SETTINGS, 0, 0, &opened);
    assert!(conn.streams.is_empty(), "창이 열렸는데 답이 남았습니다");
    assert_eq!(conn.paid.held(), 0);
    drive(&mut conn, frame_type::SETTINGS, 0, 0, &closed);
    assert!(
        resets_in(&request(&mut conn, 7, QUERY)).is_empty(),
        "보낸 답의 몫이 돌아오지 않았습니다"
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
    assert_eq!(status_in(&sent).as_deref(), Some("413"));
    assert_eq!(resets_in(&sent), [(1, error_code::NO_ERROR)]);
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
    assert_eq!(resets_in(&refused), [(1, error_code::REFUSED_STREAM)]);
    assert!(conn.streams.is_empty());
    assert_paid(&conn);
    let answered = request(&mut conn, 3, QUERY);
    assert!(resets_in(&answered).is_empty(), "{answered:?}");

    let kind = ("content-type", "message/ohttp-req");
    let unbounded = request_block("POST", "/dns-query", &[kind]);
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
    assert_eq!(
        status_in(&sent).as_deref(),
        Some("415"),
        "대조군이 무효입니다. 게이트웨이 없이 OHTTP 요청을 끝까지 받지 않았습니다"
    );
    assert_paid(&conn);
}

fn bulky_header_block(copies: usize) -> Vec<u8> {
    let mut block = doh_post_header_block();
    block.push(0x40);
    for len in [b"x-pad".len(), BULKY_FIELD - b"x-pad".len()] {
        hpack::encode_int(&mut block, len as u64, 7, 0);
        block.resize(block.len() + len, b'a');
    }
    // Index 62 is the newest dynamic table entry.
    block.extend(std::iter::repeat_n(0xbe, copies - 1));
    block
}

const BULKY_FIELD: usize = 4000;

#[test]
fn a_large_header_list_is_paid_for_while_it_is_used() {
    let copies = 2 * MAX_DNS_MESSAGE / BULKY_FIELD;
    let block = bulky_header_block(copies);
    let web = fixed_web(Vec::new());
    let mut conn = driven();
    let end = flags::END_HEADERS;
    let kept = test_alloc::kept(|| {
        drive_beside(&web, &mut conn, frame_type::HEADERS, end, 1, &block);
    });
    assert_eq!(conn.paid.held(), 0);
    assert!(kept < MAX_DNS_MESSAGE, "목록 {kept}바이트가 남았습니다");
    let answered = drive(&mut conn, frame_type::DATA, flags::END_STREAM, 1, QUERY);
    assert_eq!(
        answered.last(),
        Some(&(frame_type::DATA, 1, QUERY.to_vec()))
    );
}

#[test]
fn header_lists_the_share_cannot_pay_for_are_refused() {
    let web = fixed_web(Vec::new());
    let bulky = bulky_header_block(2 * MAX_DNS_MESSAGE / BULKY_FIELD);
    let end = flags::END_HEADERS;
    let mut conn = driven_within(16 * 1024);
    assert_eq!(drive(&mut conn, frame_type::HEADERS, end, 1, &bulky), []);
    assert_paid(&conn);
    let mut conn = driven_within(16 * 1024);
    let refused = drive_beside(&web, &mut conn, frame_type::HEADERS, end, 1, &bulky);
    assert_eq!(resets_in(&refused), [(1, error_code::REFUSED_STREAM)]);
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
fn answers_the_share_cannot_hold_are_cancelled() {
    let answer = || AppResponse::Dns {
        wire: &[1],
        max_age: 0,
    };
    let mut conn = driven_within::<()>(0);
    let mut out = Vec::new();
    conn.respond(&mut out, stream(1, 1), answer(), false);
    let kinds: Vec<u8> = frames_in(&out).iter().map(|(kind, ..)| *kind).collect();
    assert_eq!(kinds, [frame_type::HEADERS, frame_type::DATA]);

    out.clear();
    conn.respond(&mut out, stream(3, 0), answer(), false);
    assert!(conn.streams.is_empty());
    assert_eq!(resets_in(&frames_in(&out)), [(3, error_code::CANCEL)]);
}

struct Canned;

impl Site for Canned {
    type Envelope = ();

    fn doh_path(&self) -> &str {
        "/dns-query"
    }

    fn web(&self) -> Option<&dyn Web> {
        None
    }

    fn relays(&self, _: &[u8]) -> bool {
        false
    }

    fn ask(&mut self, _: u32, _: Request<'_>) -> Reply<'_, ()> {
        Reply::Now(AppResponse::Dns {
            wire: QUERY,
            max_age: 0,
        })
    }
}

#[test]
fn a_query_sent_in_two_frames_allocates_nothing() {
    let mut conn = driven_within(0);
    let mut input = frame::PREFACE.to_vec();
    write_frame(&mut input, frame_type::SETTINGS, 0, 0, &[]);
    let (now, mut out) = (Instant::now(), Vec::with_capacity(1024));
    conn.receive(&input, &mut Canned, now, &mut out).unwrap();
    let dns = [("content-type", "application/dns-message")];
    let for_a_token = request_block("POST", "/dns-query/token", &dns);
    let blocks = [doh_post_header_block(), for_a_token];
    for (sid, made) in [(1, None), (3, None), (5, Some(0)), (7, Some(0))] {
        let block = &blocks[sid as usize / 2 % 2];
        input.clear();
        write_frame(
            &mut input,
            frame_type::HEADERS,
            flags::END_HEADERS,
            sid,
            block,
        );
        write_frame(&mut input, frame_type::DATA, flags::END_STREAM, sid, QUERY);
        out.clear();
        let before = test_alloc::allocations();
        let received = conn.receive(&input, &mut Canned, now, &mut out);
        let allocations = test_alloc::allocations() - before;
        assert_eq!(received.unwrap(), (input.len(), Need::Input));
        let answered = frames_in(&out);
        assert_eq!(
            answered.last(),
            Some(&(frame_type::DATA, sid, QUERY.to_vec()))
        );
        assert!(
            made.is_none_or(|made| allocations == made),
            "{allocations}번 할당했습니다"
        );
    }
}

#[test]
fn a_connection_holds_what_it_says() {
    let web = fixed_web(Vec::new());
    // A line that adds an entry to the HPACK table.
    let added = b"\x40\x01n\x05value";
    let query = [&doh_post_header_block()[..], added].concat();
    let page = [&request_block("POST", "/upload", &[])[..], added].concat();
    let fill = |conn: &mut H2<()>| {
        let opening = flags::END_HEADERS;
        for sid in [1, 3] {
            drive(conn, frame_type::HEADERS, opening, sid, &query);
            drive(conn, frame_type::DATA, 0, sid, b"part");
        }
        drive_beside(&web, conn, frame_type::HEADERS, opening, 5, &page);
        for sid in [7, 9, 11] {
            let whole = opening | flags::END_STREAM;
            drive(conn, frame_type::HEADERS, whole, sid, &query);
            drive(conn, frame_type::DATA, 0, sid, b"late");
        }
    };
    fill(&mut driven());
    let mut conn = driven();
    let kept = test_alloc::kept(|| fill(&mut conn));
    assert_eq!(kept, conn.held() + conn.paid());
}

#[test]
fn a_page_request_is_paid_for_and_keeps_its_body_in_order() {
    let web = fixed_web(b"HTTP/1.1 200 OK\r\n\r\n".to_vec());
    let page = request_block("POST", "/upload", &[]);
    let open = |conn: &mut H2<()>| {
        let opening = flags::END_HEADERS;
        drive_beside(&web, conn, frame_type::HEADERS, opening, 1, &page)
    };
    let mut conn = driven_within(0);
    let refused = open(&mut conn);
    assert!(refused.contains(&(frame_type::DATA, 1, b"busy".to_vec())));
    assert_eq!(resets_in(&refused), [(1, error_code::NO_ERROR)]);
    assert!(conn.streams.is_empty());

    let mut conn = driven();
    open(&mut conn);
    for (flags, part) in [(0, "one"), (0, "two"), (flags::END_STREAM, "three")] {
        let part = part.as_bytes();
        drive_beside(&web, &mut conn, frame_type::DATA, flags, 1, part);
    }
    let seen = web.seen.lock().unwrap();
    assert_eq!(String::from_utf8_lossy(&seen[0].1), "onetwothree");
}

#[test]
fn an_answer_goes_on_where_its_window_closed() {
    let body: Vec<u8> = (0..300).map(|at| at as u8).collect();
    let http = [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 300\r\n\r\n"[..],
        &body,
    ]
    .concat();
    let more = 100u32.to_be_bytes();
    let dns = AppResponse::Dns {
        wire: &body,
        max_age: 0,
    };
    for answer in [dns, relayed(&http)] {
        let (mut conn, mut out) = (driven(), Vec::new());
        conn.last_client_stream = 1;
        conn.respond(&mut out, stream(1, 100), answer, false);
        let mut sent = data_on(&frames_in(&out), 1);
        for taken in [100, 200, 300] {
            assert_eq!(sent, body[..taken]);
            assert_paid(&conn);
            let frames = drive(&mut conn, frame_type::WINDOW_UPDATE, 0, 1, &more);
            sent.extend(data_on(&frames, 1));
        }
        assert_eq!((sent.len(), conn.paid.held()), (300, 0));
    }
    let mut conn = driven();
    conn.respond(&mut Vec::new(), stream(1, 300), relayed(&http), false);
    assert_eq!(conn.paid.held(), 0, "다 보낸 답의 몫이 남았습니다");
}

#[test]
fn a_waiting_body_is_paid_for_once() {
    static BODY: [u8; 300] = [7; 300];
    let budget = Arc::new(Budget::new(1024));
    let paid = Buffer::adopt(Share::new(budget.clone()), BODY.to_vec()).unwrap();
    for (body, held) in [
        (Body::Fixed(&BODY), 0),
        (Body::Paid(paid), 0),
        (Body::Owned(BODY.to_vec()), BODY.len()),
    ] {
        let mut conn = driven();
        conn.last_client_stream = 1;
        let answer = AppResponse::Http(HttpReply::new("200", Vec::new(), body));
        let mut out = Vec::new();
        conn.respond(&mut out, stream(1, 100), answer, false);
        assert_eq!(conn.paid.held(), held);
        let more = 300u32.to_be_bytes();
        let frames = drive(&mut conn, frame_type::WINDOW_UPDATE, 0, 1, &more);
        let sent = [data_on(&frames_in(&out), 1), data_on(&frames, 1)].concat();
        assert_eq!((sent, conn.paid.held()), (BODY.to_vec(), 0));
    }
    assert_eq!(budget.used(), 0, "다 보낸 본문의 몫이 남았습니다");
}

#[test]
fn an_answer_makes_room_for_itself_once() {
    let mut conn = driven();
    let answer = AppResponse::Dns {
        wire: QUERY,
        max_age: 0,
    };
    let before = test_alloc::allocations();
    conn.respond(&mut Vec::new(), stream(1, INITIAL_WINDOW), answer, false);
    assert_eq!(test_alloc::allocations() - before, 1);
}

#[test]
fn a_request_buffer_grows_no_larger_than_the_request_may_be() {
    let kind = ("content-type", "application/dns-message");
    let named = "/dns-query/phone";
    for (path, kept) in [("/dns-query", 0), (named, named.len())] {
        let mut conn = driven();
        let block = request_block("POST", path, &[kind]);
        drive(
            &mut conn,
            frame_type::HEADERS,
            flags::END_HEADERS,
            1,
            &block,
        );
        for _ in 0..3 {
            drive(&mut conn, frame_type::DATA, 0, 1, &[0; DEFAULT_MAX_FRAME]);
        }
        assert_eq!(conn.paid.held(), kept + MAX_DNS_MESSAGE, "{path}");
    }
}
