use super::*;
use crate::h3::frames::{FRAME_DATA, FRAME_HEADERS};
use crate::h3::testing::{
    encoded_headers, frames_in, fresh, h3_pair, h3_pair_with_server_tp, h3_params, message,
    pump_h3, request_without_path, send_second_control_stream,
};
use crate::h3::{H3_NO_ERROR, H3_REQUEST_CANCELLED};
use crate::params::TransportParams;
use crate::testing::unfinished_head;
use onetdns_http2::server::MAX_ODOH_MESSAGE;
use onetdns_http2::HttpResponse;

impl H3Connection {
    pub(crate) fn take_requests(&mut self) -> Vec<(u64, Vec<u8>)> {
        std::iter::from_fn(|| self.next_request("/dns-query", usize::MAX).unwrap())
            .map(|request| (request.stream, request.body))
            .collect()
    }

    pub(crate) fn answer(&mut self, id: u64, wire: &[u8], max_age: u32) {
        self.respond(id, encode_response(AppResponse::Dns { wire, max_age }));
    }

    pub(crate) fn take_datagram(&mut self) -> Option<Vec<u8>> {
        self.conn.take_datagram()
    }

    pub(crate) fn recv_copy(&mut self, dg: &[u8]) -> Result<(), QuicError> {
        self.conn.recv_copy(dg)
    }
}

#[test]
fn settings_go_out_with_the_first_flight() {
    let (mut client, mut server) = h3_pair();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    assert!(server.take_requests().is_empty());
    while let Some(dg) = server.take_datagram() {
        client.conn_mut().recv_copy(&dg).unwrap();
    }
    let mut settings = vec![0x00];
    encode_frame(&mut settings, crate::h3::FRAME_SETTINGS, &[]);
    assert_eq!(
        client.conn_mut().take_readable(),
        vec![(3, settings, false)],
        "서버의 첫 데이터그램들에 SETTINGS가 없습니다"
    );
}

#[test]
fn a_request_that_refers_to_the_table_closes_the_connection() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let mut request = Vec::new();
    // An indexed line from the dynamic table.
    encode_frame(&mut request, FRAME_HEADERS, &[0x00, 0x00, 0x80]);
    encode_frame(&mut request, FRAME_DATA, b"\x00\x00 query");
    client.conn_mut().send_stream(0, &request, true).unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    assert_eq!(
        server.next_request("/dns-query", usize::MAX).err(),
        Some(H3Error::DecompressionFailed.into())
    );
}

#[test]
fn unfinished_requests_count_against_the_window() {
    let window = 3000;
    let tp = TransportParams {
        initial_max_data: window,
        ..h3_params()
    };
    let (mut client, mut server) = h3_pair_with_server_tp(None, None, tp);
    pump_h3(&mut client, &mut server);
    client
        .conn_mut()
        .send_stream(0, &unfinished_head(2000), false)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.untaken_stream_bytes(), 2000);

    server.allow_peer_data(window);
    client
        .conn_mut()
        .send_stream(4, &unfinished_head(4000), false)
        .unwrap();
    pump_h3(&mut client, &mut server);
    let untaken = server.untaken_stream_bytes();
    assert!(
        untaken <= window,
        "끝나지 않은 요청이 창 {window}바이트를 넘어 {untaken}바이트 들어왔습니다"
    );
}

#[test]
fn a_request_whose_header_list_outgrows_the_room_is_rejected_unprocessed() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let mut section = Vec::new();
    let head: [(&[u8], &[u8]); 5] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.example"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
    ];
    qpack::encode_field_section(&mut section, head);
    // Each byte names a line of the static table 69 bytes long.
    section.extend([0xc0 | 58; 1000]);
    let mut list = Fields::default();
    qpack::decode(&section, &mut list, |_| true).unwrap();
    let excess = list.retained_bytes() - MAX_DNS_MESSAGE;
    let mut request = Vec::new();
    encode_frame(&mut request, FRAME_HEADERS, &section);
    encode_frame(&mut request, FRAME_DATA, b"\x00\x00 query");

    for (sent, short, taken) in [(0, 1, false), (4, 0, true)] {
        client.conn_mut().send_stream(sent, &request, true).unwrap();
        while let Some(dg) = client.take_datagram() {
            server.conn.recv_copy(&dg).unwrap();
        }
        let (id, data, fin) = server.conn.next_readable().unwrap();
        assert_eq!((id, data.len(), fin), (sent, request.len(), true));
        let ceiling = server.retained_payload_bytes() + data.capacity() + excess - short;
        let request = server.on_request((id, data, fin), "/dns-query", ceiling);
        assert_eq!(request.unwrap().is_some(), taken);
    }
    while let Some(dg) = server.take_datagram() {
        client.conn_mut().recv_copy(&dg).unwrap();
    }
    assert_eq!(
        client.conn_mut().take_resets(),
        vec![(0, H3_REQUEST_REJECTED)]
    );
    assert!(!server.conn().is_closed());
}

#[test]
fn retained_memory_counts_an_unfinished_request() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let baseline = server.retained_payload_bytes();
    let unfinished = 0;
    for part in unfinished_head(6 * 1024).chunks(3 * 1024) {
        client
            .conn_mut()
            .send_stream(unfinished, part, false)
            .unwrap();
        pump_h3(&mut client, &mut server);
    }
    let capacity = server.requests[&unfinished].buf.capacity();
    assert_eq!((server.buffered, server.held), (6 * 1024, capacity));
    assert!(server.retained_payload_bytes() >= baseline + capacity);

    client
        .conn_mut()
        .reset_stream(unfinished, H3_REQUEST_CANCELLED)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert!(server.requests.is_empty());
    assert_eq!(
        (server.buffered, server.held),
        (0, 0),
        "리셋된 요청의 버퍼가 남았습니다"
    );

    let request = request_without_path();
    let (head, rest) = request.split_at(1);
    for (part, fin) in [(head, false), (rest, true)] {
        client.conn_mut().send_stream(4, part, fin).unwrap();
        pump_h3(&mut client, &mut server);
        assert_eq!((server.buffered > 0, server.held > 0), (!fin, !fin));
    }
}

#[test]
fn a_request_stream_keeps_at_least_its_stream_bytes() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let http3 = |server: &H3Connection| {
        server.retained_payload_bytes() - server.conn.retained_payload_bytes()
    };
    let before = http3(&server);
    // Fills a map to its capacity, so no slack hides an overcount.
    let streams = 56;
    for number in 0..streams {
        client
            .conn_mut()
            .send_stream(number << 2, b"\x00", false)
            .unwrap();
    }
    pump_h3(&mut client, &mut server);
    assert_eq!(
        server.requests.len(),
        streams as usize,
        "대조군이 무효입니다. 끝나지 않은 요청마다 항목이 생기지 않았습니다"
    );
    let kept = http3(&server) - before;
    let counted = H3Connection::PEER_STREAM_BYTES - Connection::PEER_STREAM_BYTES;
    assert!(
        kept >= streams as usize * counted,
        "요청 스트림 하나가 HTTP/3 에 쥐는 양을 실제보다 많게 셌습니다: 스트림 {streams}개가 \
         {kept} 바이트"
    );
}

#[test]
fn a_stream_of_an_unknown_type_is_counted() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let http3 = |server: &H3Connection| {
        server.retained_payload_bytes() - server.conn.retained_payload_bytes()
    };
    let before = http3(&server);
    let stream = client.conn_mut().open_uni_stream().unwrap();
    let unknown = [0x21, 0];
    client
        .conn_mut()
        .send_stream(stream, &unknown, false)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert!(http3(&server) > before);
}

#[test]
fn request_frame_order_violation_closes_the_connection() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let mut data_first = Vec::new();
    encode_frame(&mut data_first, FRAME_DATA, b"not a request");
    client.conn_mut().send_stream(0, &data_first, true).unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    assert_eq!(
        server.next_request("/dns-query", usize::MAX).err(),
        Some(H3Error::FrameUnexpected.into())
    );
    while let Some(dg) = server.take_datagram() {
        client.conn_mut().recv_copy(&dg).unwrap();
    }
    assert_eq!(
        client.conn_mut().peer_close().map(|close| close.error_code),
        Some(H3Error::FrameUnexpected.code())
    );
}

#[test]
fn malformed_request_receives_immediate_bad_request_response() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let stream = client.send_raw_request(&request_without_path()).unwrap();
    pump_h3(&mut client, &mut server);

    assert_eq!(
        client.take_responses(),
        vec![(stream, HttpResponse::Status(400))]
    );
    assert!(!server.conn().is_closed());
}

#[test]
fn stopped_request_stream_fails_alone() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let cancelled = client.ask(b"\x00\x00 cancelled").unwrap();
    assert_eq!(pump_h3(&mut client, &mut server).len(), 1);
    client
        .conn_mut()
        .stop_sending(cancelled, H3_REQUEST_CANCELLED);
    pump_h3(&mut client, &mut server);
    server.answer(cancelled, b"\x00\x00 late", 60);
    assert!(!server.conn().is_closed());

    let next = client.ask(b"\x00\x00 next").unwrap();
    assert_eq!(
        pump_h3(&mut client, &mut server),
        vec![(next, b"\x00\x00 next".to_vec())]
    );
    server.answer(next, b"\x00\x00 answer", 60);
    pump_h3(&mut client, &mut server);
    assert!(client
        .take_responses()
        .contains(&(next, fresh(b"\x00\x00 answer"))));
}

#[test]
fn go_away_names_the_first_request_not_seen() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let kept = client.ask(b"\x00\x00 kept").unwrap();
    assert_eq!(pump_h3(&mut client, &mut server).len(), 1);

    let raced = client.ask(b"\x00\x00 raced").unwrap();
    server.go_away().unwrap();
    assert!(
        pump_h3(&mut client, &mut server).is_empty(),
        "GOAWAY 뒤에 온 요청을 처리했습니다"
    );
    assert_eq!(
        client.take_responses(),
        vec![(raced, HttpResponse::Refused)]
    );

    server.answer(kept, b"\x00\x00 kept", 0);
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(kept, fresh(b"\x00\x00 kept"))]
    );
    assert!(!client.conn().is_closed() && !server.conn().is_closed());
}

#[test]
fn requests_refused_by_go_away_are_rejected() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    server.go_away().unwrap();
    let raced = client.ask(b"\x00\x00 raced").unwrap();
    let begun = client.send_raw_part(b"\x01").unwrap();
    while let Some(datagram) = client.take_datagram() {
        server.recv_copy(&datagram).unwrap();
    }
    assert!(server.take_requests().is_empty());
    assert_eq!(
        server.conn.asked_to_stop(),
        [(begun, H3_REQUEST_REJECTED)],
        "다 온 요청에는 그만 보내라고 할 필요가 없습니다"
    );
    while let Some(datagram) = server.take_datagram() {
        client.conn_mut().recv_copy(&datagram).unwrap();
    }
    assert_eq!(
        client.conn_mut().take_resets(),
        vec![(raced, H3_REQUEST_REJECTED), (begun, H3_REQUEST_REJECTED)]
    );
}

#[test]
fn a_request_left_unanswered_is_not_called_unprocessed() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let id = client.ask(b"\x00\x00 dropped").unwrap();
    assert_eq!(pump_h3(&mut client, &mut server).len(), 1);
    server.respond(id, None);
    pump_h3(&mut client, &mut server);
    assert_eq!(client.take_responses(), [(id, HttpResponse::Reset)]);
}

#[test]
fn immediate_status_to_a_stopped_stream_keeps_the_connection() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let invalid = request_without_path();
    client
        .conn_mut()
        .send_stream(0, &invalid[..1], false)
        .unwrap();
    pump_h3(&mut client, &mut server);
    client.conn_mut().stop_sending(0, H3_REQUEST_CANCELLED);
    pump_h3(&mut client, &mut server);
    client
        .conn_mut()
        .send_stream(0, &invalid[1..], true)
        .unwrap();
    assert!(pump_h3(&mut client, &mut server).is_empty());
    assert!(!server.conn().is_closed());
}

#[test]
fn stopped_control_stream_is_a_connection_error() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let control = server.control.stream().expect("서버 제어 스트림");
    client.conn_mut().stop_sending(control, 0);
    // Only the client's datagrams are relayed, as the server's reset ends the stream too.
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    assert_eq!(server.go_away(), Err(H3Error::ClosedCriticalStream.into()));
    assert!(
        server.conn().is_closed(),
        "필수 스트림이 닫혔는데 연결을 닫지 않았습니다"
    );
    while let Some(dg) = server.take_datagram() {
        client.conn_mut().recv_copy(&dg).unwrap();
    }
    assert_eq!(
        client.conn_mut().peer_close().map(|close| close.error_code),
        Some(H3Error::ClosedCriticalStream.code())
    );
}

#[test]
fn doh3_answers_keep_out_of_shared_caches() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let id = client.ask(b"\x00\x00 query").unwrap();
    assert_eq!(pump_h3(&mut client, &mut server).len(), 1);

    server.answer(id, b"\x00\x00 answer", 137);
    while let Some(dg) = server.take_datagram() {
        client.conn_mut().recv_copy(&dg).unwrap();
    }
    let (_, stream, _) = client
        .conn_mut()
        .take_readable()
        .into_iter()
        .find(|(stream_id, ..)| *stream_id == id)
        .expect("응답 스트림이 와야 합니다");
    let (_, section) = frames_in(&stream)
        .into_iter()
        .find(|(frame_type, _)| *frame_type == FRAME_HEADERS)
        .expect("응답에 HEADERS 프레임이 있어야 합니다");
    let mut fields = onetdns_http2::Fields::default();
    crate::qpack::decode(section, &mut fields, |_| true).expect("응답 헤더를 읽어야 합니다");
    assert_eq!(
        fields.get(b"cache-control"),
        Some(b"private, max-age=137".as_slice()),
        "HTTP/3 응답이 공유 캐시를 막고 신선도를 알려야 합니다: {fields:?}"
    );
}

#[test]
fn http3_connection_error_reaches_the_peer() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    send_second_control_stream(client.conn_mut());
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    assert_eq!(
        server.next_request("/dns-query", usize::MAX).err(),
        Some(H3Error::StreamCreation.into()),
        "두 번째 제어 스트림을 받아들였습니다"
    );
    assert!(server.conn().is_closed());

    while let Some(dg) = server.take_datagram() {
        client.conn_mut().recv_copy(&dg).unwrap();
    }
    let close = client
        .conn_mut()
        .peer_close()
        .cloned()
        .expect("종료 사유가 오지 않았습니다");
    assert_eq!(close.error_code, H3Error::StreamCreation.code());
    assert_eq!(close.frame_type, None, "응용 계층 종료여야 합니다");
}

#[test]
fn closed_connection_leaves_pending_requests_alone() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    client.ask(b"\x00\x00 pending").unwrap();
    while let Some(dg) = client.take_datagram() {
        server.conn_mut().recv_copy(&dg).unwrap();
    }
    server.conn_mut().close(H3Error::Internal.code(), "");
    while server.take_datagram().is_some() {}

    client.ask(b"\x00\x00 late").unwrap();
    while let Some(dg) = client.take_datagram() {
        assert_eq!(server.recv_copy(&dg), Ok(()));
    }
    assert!(server.take_requests().is_empty());
    assert!(
        server.take_datagram().is_some(),
        "closing 기간에는 늦게 온 패킷에 종료 프레임으로 답해야 합니다"
    );
}

const POST: [(&[u8], &[u8]); 5] = [
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"dns.test"),
    (b":path", b"/dns-query"),
    (b"content-type", b"application/dns-message"),
];

fn outcome(stream: &[u8], limit: usize) -> Result<H3Request, String> {
    let mut request = Unfinished {
        buf: stream.to_vec(),
        ..Unfinished::default()
    };
    let read = request.read("/dns-query", limit);
    read.and_then(|()| request.end(0))
        .map_err(|refused| match refused {
            Refused::Connection(error) => format!("{error:?}"),
            Refused::Status(status) => status.into(),
            Refused::Unpaid => "unpaid".into(),
        })
}

fn judged(headers: &[(&[u8], &[u8])], content: &[u8]) -> Result<H3Request, String> {
    let head = encoded_headers(headers);
    let mut frames = vec![(FRAME_HEADERS, &head[..])];
    if !content.is_empty() {
        frames.push((FRAME_DATA, content));
    }
    outcome(&message(&frames), usize::MAX)
}

fn refusal(headers: &[(&[u8], &[u8])], content: &[u8]) -> Option<String> {
    judged(headers, content).err()
}

#[test]
fn a_request_is_handed_on_in_the_buffer_it_came_in() {
    let mut stream = message(&[
        (FRAME_HEADERS, &encoded_headers(&POST)),
        (FRAME_DATA, b"\x12\x34 query"),
    ]);
    stream.shrink_to_fit();
    let (arrived, room) = (stream.as_ptr(), stream.capacity());
    let mut request = Unfinished {
        buf: stream,
        ..Unfinished::default()
    };
    assert!(request.read("/dns-query", usize::MAX).is_ok());
    let Ok(request) = request.end(4) else {
        panic!("온전한 요청을 받지 않았습니다");
    };
    assert_eq!(request.stream, 4);
    assert_eq!(request.media, Some(Media::Dns));
    assert_eq!(request.body, b"\x12\x34 query");
    assert_eq!(
        request.body.as_ptr(),
        arrived,
        "질의를 새 버퍼에 옮겼습니다"
    );
    assert!(request.target.is_empty(), "DoH 경로는 따로 두지 않습니다");
    assert_eq!(request.held(), room);
}

#[test]
fn a_get_keeps_the_target_that_carries_its_query() {
    let mut get = POST[..4].to_vec();
    get[0].1 = b"GET";
    let path = b"/dns-query/kids?ct&dns=AAABAAAB";
    get[3].1 = path;
    let request = judged(&get, b"").ok().unwrap();
    assert_eq!((request.media, &request.target[..]), (None, &path[..]));
    assert_eq!(refusal(&get, b"body").as_deref(), Some("400"));
}

#[test]
fn every_dns_media_type_is_taken_and_no_other() {
    let most = [
        (&b"application/dns-message"[..], Media::Dns, MAX_DNS_MESSAGE),
        (
            b"application/oblivious-dns-message",
            Media::Oblivious,
            MAX_ODOH_MESSAGE,
        ),
    ];
    let mut post = POST;
    for (name, media, most) in most {
        post[4].1 = name;
        let request = judged(&post, &vec![0; most]).ok().unwrap();
        assert_eq!((request.media, request.body.len()), (Some(media), most));
        let past = refusal(&post, &vec![0; most + 1]);
        assert_eq!(past.as_deref(), Some("413"), "{media:?}");
    }
    post[4].1 = b"text/plain";
    assert_eq!(refusal(&post, b"query").as_deref(), Some("415"));
    assert_eq!(refusal(&POST[..4], b"query").as_deref(), Some("415"));
}

#[test]
fn a_request_that_breaks_a_rule_is_refused() {
    let with = |field| [&POST[..], &[field]].concat();
    for (status, headers) in [
        ("400", with((b"content-type", b"text/plain"))),
        ("400", with((b"content-length", b"4"))),
        ("400", with((b"content-length", b"6"))),
        ("400", with((b"content-length", b"+5"))),
        ("400", with((b":method", b"GET"))),
        ("400", with((b"connection", b"close"))),
        ("400", with((b"host", b"other.test"))),
        ("413", with((b"content-length", b"65536"))),
    ] {
        let refused = refusal(&headers, b"query");
        assert_eq!(refused.as_deref(), Some(status), "{headers:?}");
    }
    let mut put = POST;
    put[0].1 = b"PUT";
    assert_eq!(refusal(&put, b"query").as_deref(), Some("405"));
    assert!(judged(&with((b"host", b"dns.test")), b"query").is_ok());
    assert!(judged(&with((b"content-length", b"5")), b"query").is_ok());

    let head = encoded_headers(&POST);
    let twice = message(&[(FRAME_HEADERS, &head), (FRAME_HEADERS, &head)]);
    assert_eq!(outcome(&twice, usize::MAX).err().as_deref(), Some("400"));
    assert_eq!(outcome(&[], usize::MAX).err().as_deref(), Some("400"));
}

#[test]
fn a_header_list_past_the_limit_is_unpaid() {
    let head = encoded_headers(&POST);
    let stream = message(&[(FRAME_HEADERS, &head), (FRAME_DATA, b"query")]);
    let mut list = Fields::default();
    qpack::decode(&head, &mut list, |_| true).unwrap();
    // The list keeps the room of a longer one, so the limit is met only from nothing.
    Fields::lend(|lent| *lent = Fields::default());
    let needed = list.retained_bytes();
    assert!(outcome(&stream, needed).is_ok());
    Fields::lend(|lent| *lent = Fields::default());
    let refused = outcome(&stream, needed - 1).err();
    assert_eq!(refused.as_deref(), Some("unpaid"));
}

#[test]
fn a_refused_request_is_answered_before_it_ends() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let mut put = POST;
    put[0].1 = b"PUT";
    let mut stream = message(&[(FRAME_HEADERS, &encoded_headers(&put))]);
    varint::write(&mut stream, FRAME_DATA);
    varint::write(&mut stream, 1 << 30);
    let id = client.send_raw_part(&stream).unwrap();
    while let Some(datagram) = client.take_datagram() {
        server.recv_copy(&datagram).unwrap();
    }
    assert_eq!(server.take_requests(), []);
    assert_eq!(server.conn.asked_to_stop(), [(id, H3_NO_ERROR)]);
    pump_h3(&mut client, &mut server);
    assert_eq!(client.take_responses(), [(id, HttpResponse::Status(405))]);
    assert_eq!(
        client.conn_mut().send_stream(id, b"content", false),
        Err(QuicError::StreamClosed),
        "본문을 그만 보내라고 하지 않았습니다"
    );
    assert_eq!((server.buffered, server.held), (0, 0));

    let next = client.ask(b"\x00\x00 next").unwrap();
    let asked = pump_h3(&mut client, &mut server);
    assert_eq!(asked, [(next, b"\x00\x00 next".to_vec())]);
}

#[test]
fn content_past_its_limit_is_refused_as_it_comes() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let mut stream = message(&[(FRAME_HEADERS, &encoded_headers(&POST))]);
    varint::write(&mut stream, FRAME_DATA);
    varint::write(&mut stream, 1 << 30);
    stream.resize(stream.len() + MAX_DNS_MESSAGE + 1, 0);
    let window = 2 * MAX_DNS_MESSAGE as u64;
    server.conn_mut().allow_peer_data(window);
    pump_h3(&mut client, &mut server);
    let id = client.send_raw_part(&stream).unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(client.take_responses(), [(id, HttpResponse::Status(413))]);
    assert_eq!((server.buffered, server.held), (0, 0));
}
