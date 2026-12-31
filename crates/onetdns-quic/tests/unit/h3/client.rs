use super::*;
use crate::h3::frames::{encode_frame, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS};
use crate::h3::testing::message;
use crate::h3::testing::{
    encoded_headers, fresh, h3_pair, h3_pair_with, h3_pair_with_server_tp, pump_h3,
    send_second_control_stream,
};
use crate::h3::H3Connection;
use crate::params::TransportParams;
use crate::testing::unfinished_head;
use crate::varint;

fn asked(payload: Payload) -> Asked {
    Asked {
        payload,
        message: Message::default(),
        awaited: None,
        held: None,
    }
}

impl H3Client {
    pub(crate) fn ask(&mut self, query: &[u8]) -> Result<u64, QuicError> {
        self.send_request("dns.example", "/dns-query", query, Payload::Dns)
    }

    pub(crate) fn send_raw_request(&mut self, message: &[u8]) -> Result<u64, QuicError> {
        let id = self.send_raw_part(message)?;
        self.conn.send_stream(id, &[], true)?;
        Ok(id)
    }

    pub(crate) fn send_raw_part(&mut self, message: &[u8]) -> Result<u64, QuicError> {
        let id = self.next_bidi << 2;
        self.conn.send_stream(id, message, false)?;
        self.next_bidi += 1;
        self.in_flight.insert(id, asked(Payload::Dns));
        Ok(id)
    }

    pub(crate) fn take_responses(&mut self) -> Vec<(u64, HttpResponse)> {
        std::iter::from_fn(|| self.next_response()).collect()
    }

    pub(crate) fn take_datagram(&mut self) -> Option<Vec<u8>> {
        self.conn.take_datagram()
    }

    pub(crate) fn recv_copy(&mut self, dg: &[u8]) -> Result<(), QuicError> {
        self.recv_datagram(&mut dg.to_vec())
    }
}

#[test]
fn a_request_goes_out_with_transaction_id_0() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let stream = client.ask(b"\x12\x34 query").unwrap();
    assert_eq!(
        pump_h3(&mut client, &mut server),
        vec![(stream, b"\x00\x00 query".to_vec())]
    );
}

#[test]
fn ready_responses_give_back_their_room_after_a_peak() {
    const REQUESTS: usize = 64;
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    for _ in 0..REQUESTS {
        client.ask(b"\x00\x00 query").unwrap();
    }
    for (id, _) in pump_h3(&mut client, &mut server) {
        server.answer(id, b"\x00\x00 answer", 60);
    }
    pump_h3(&mut client, &mut server);
    assert_eq!(client.take_responses().len(), REQUESTS);
    let capacity = client.ready.capacity();
    assert!(
        capacity <= 4 * 2,
        "응답 대기열이 정점의 자리 {capacity}칸을 쥐고 있습니다"
    );
}

#[test]
fn answer_without_a_dns_message_keeps_the_connection() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let refused = client.ask(b"\x00\x00 refused").unwrap();
    let answered = client.ask(b"\x00\x00 answered").unwrap();
    assert_eq!(pump_h3(&mut client, &mut server).len(), 2);

    let page: &[u8] = b"<html>not found</html>";
    let length = page.len().to_string();
    let headers: [(&[u8], &[u8]); 3] = [
        (b":status", b"404"),
        (b"content-type", b"text/html"),
        (b"content-length", length.as_bytes()),
    ];
    let mut payload = Vec::new();
    encode_frame(&mut payload, FRAME_HEADERS, &encoded_headers(&headers));
    encode_frame(&mut payload, FRAME_DATA, page);
    server
        .conn_mut()
        .send_stream(refused, &payload, true)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(refused, HttpResponse::Status(404))]
    );
    assert!(
        !client.conn().is_closed() && !server.conn().is_closed(),
        "DNS 가 아닌 답 하나에 연결이 닫혔습니다"
    );

    server.answer(answered, b"\x00\x00 answer", 0);
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(answered, fresh(b"\x00\x00 answer"))]
    );
}

#[test]
fn a_response_without_room_fails_only_that_request() {
    const BUDGET: usize = 4096;
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let budget = Arc::new(Budget::new(BUDGET));
    client.budget = budget.clone();
    let answered = client.ask(b"\x00\x00 answered").unwrap();
    assert_eq!(pump_h3(&mut client, &mut server).len(), 1);

    let head = encoded_headers(&[(b":status", b"200"), DNS]);
    let content = [b'x'; 4 * BUDGET];
    let long = message(&[(FRAME_HEADERS, &head), (FRAME_DATA, &content)]);
    let unfinished = unfinished_head(2 * BUDGET);
    for (response, fin) in [(&long, false), (&long, true), (&unfinished, false)] {
        let id = client.ask(b"\x00\x00 query").unwrap();
        assert_eq!(pump_h3(&mut client, &mut server).len(), 1);
        server.conn_mut().send_stream(id, response, fin).unwrap();
        pump_h3(&mut client, &mut server);
        assert_eq!(client.take_responses(), vec![(id, HttpResponse::NoRoom)]);
        assert_eq!(budget.used(), 0, "끝난 응답의 몫이 남았습니다");
        if !fin {
            assert_eq!(
                server.conn_mut().send_stream(id, b"more", false),
                Err(QuicError::StreamClosed),
                "남은 응답을 STOP_SENDING 으로 거절해야 합니다"
            );
        }
    }

    let ended = client.ask(b"\x00\x00 query").unwrap();
    let mut first = long;
    let rest = first.split_off(100);
    client.on_response(ended, first, false).unwrap();
    client.on_response(ended, rest, true).unwrap();
    assert_eq!(client.take_responses(), vec![(ended, HttpResponse::NoRoom)]);

    assert!(
        !client.conn().is_closed() && !server.conn().is_closed(),
        "예산을 넘은 응답에 연결이 닫혔습니다"
    );
    assert!(
        client.in_flight.keys().eq([&answered]),
        "끝난 응답 스트림의 상태가 남았습니다"
    );
    server.answer(answered, b"\x00\x00 answer", 0);
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(answered, fresh(b"\x00\x00 answer"))]
    );
}

#[test]
fn malformed_response_is_reported_without_waiting_for_timeout() {
    let (mut client, _) = h3_pair();
    client
        .in_flight
        .extend([0, 4].map(|id| (id, asked(Payload::Dns))));
    let mut data_first = Vec::new();
    encode_frame(&mut data_first, FRAME_DATA, b"not a response");
    assert_eq!(
        client.on_response(0, data_first, true),
        Err(H3Error::FrameUnexpected.into())
    );

    let mut without_status = Vec::new();
    encode_frame(
        &mut without_status,
        FRAME_HEADERS,
        &encoded_headers(&[(b"content-type", b"application/dns-message")]),
    );
    encode_frame(&mut without_status, FRAME_DATA, b"dns");
    assert_eq!(
        client.on_response(4, without_status, true),
        Err(H3Error::Message.into())
    );
}

#[test]
fn many_answers_arriving_at_once_keep_the_connection() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let requests = 2 * TransportParams::server_defaults().initial_max_streams_bidi;
    server.conn_mut().allow_peer_streams(requests);
    pump_h3(&mut client, &mut server);
    for _ in 0..requests {
        client.ask(b"\x00\x00 query").unwrap();
    }
    let asked = pump_h3(&mut client, &mut server);
    assert_eq!(
        asked.len() as u64,
        requests,
        "대조군이 무효입니다. 서버가 요청을 모두 받지 못했습니다"
    );
    for (stream, _) in asked {
        server.answer(stream, b"\x00\x00 answer", 0);
    }
    pump_h3(&mut client, &mut server);
    assert!(
        !client.conn().is_closed(),
        "쌓인 답의 수 때문에 연결이 닫혔습니다"
    );
    assert_eq!(client.take_responses().len() as u64, requests);
}

#[test]
fn a_reset_request_says_whether_the_server_processed_it() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let cancelled = client.ask(b"\x00\x00 cancelled").unwrap();
    let rejected = client.ask(b"\x00\x00 rejected").unwrap();
    assert_eq!(pump_h3(&mut client, &mut server).len(), 2);

    server
        .conn_mut()
        .reset_stream(cancelled, H3_REQUEST_CANCELLED)
        .unwrap();
    (server
        .conn_mut()
        .reset_stream(rejected, H3_REQUEST_REJECTED))
    .unwrap();
    pump_h3(&mut client, &mut server);
    let mut responses = client.take_responses();
    responses.sort_unstable_by_key(|(stream, _)| *stream);
    assert_eq!(
        responses,
        vec![
            (cancelled, HttpResponse::Reset),
            (rejected, HttpResponse::Refused)
        ]
    );
    assert!(!client.conn().is_closed() && !server.conn().is_closed());
}

#[test]
fn a_cancelled_request_asks_the_server_to_stop_and_gives_no_result() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let unanswered = client.ask(b"\x00\x00 unanswered").unwrap();
    let late = client.ask(b"\x00\x00 late").unwrap();
    assert_eq!(pump_h3(&mut client, &mut server).len(), 2);

    server.answer(late, b"\x00\x00 answer", 0);
    client.cancel(unanswered);
    client.cancel(late);
    assert!(!client.awaits_answer(), "취소한 요청의 상태가 남았습니다");
    pump_h3(&mut client, &mut server);
    assert_eq!(
        server.conn_mut().send_stream(unanswered, b"answer", true),
        Err(QuicError::StreamClosed),
        "서버가 취소를 받지 못했습니다"
    );
    pump_h3(&mut client, &mut server);
    assert_eq!(client.take_responses(), []);
    assert!(!client.conn().is_closed() && !server.conn().is_closed());
}

#[test]
fn a_request_cancelled_before_it_is_sent_never_reaches_the_server() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let cancelled = client.ask(b"\x00\x00 cancelled").unwrap();
    client.cancel(cancelled);
    assert_eq!(pump_h3(&mut client, &mut server), []);
    assert!(!client.conn().is_closed() && !server.conn().is_closed());
}

fn send_goaway(server: &mut H3Connection, first_unprocessed: u64) {
    let control = server.control.stream().expect("서버 제어 스트림");
    let mut payload = Vec::new();
    varint::write(&mut payload, first_unprocessed);
    let mut frame = Vec::new();
    encode_frame(&mut frame, FRAME_GOAWAY, &payload);
    server
        .conn_mut()
        .send_stream(control, &frame, false)
        .unwrap();
}

#[test]
fn goaway_refuses_new_and_unprocessed_requests() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let kept = client.ask(b"\x00\x00 kept").unwrap();
    let unprocessed = client.ask(b"\x00\x00 unprocessed").unwrap();
    assert_eq!(pump_h3(&mut client, &mut server).len(), 2);

    send_goaway(&mut server, unprocessed);
    pump_h3(&mut client, &mut server);
    assert!(client.is_going_away());
    assert_eq!(
        client.take_responses(),
        vec![(unprocessed, HttpResponse::Refused)]
    );
    assert_eq!(client.ask(b"\x00\x00 late"), Err(QuicError::GoingAway));

    server.answer(kept, b"\x00\x00 kept", 0);
    server.answer(unprocessed, b"\x00\x00 contradicts goaway", 0);
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(kept, fresh(b"\x00\x00 kept"))],
        "처리하지 않는다고 알린 요청의 결과가 두 번 나왔습니다"
    );
    assert!(!client.conn().is_closed());
}

#[test]
fn a_reset_under_a_goaway_keeps_its_own_verdict() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let below = client.ask(b"\x00\x00 below").unwrap();
    let above = client.ask(b"\x00\x00 above").unwrap();
    assert_eq!(pump_h3(&mut client, &mut server).len(), 2);

    send_goaway(&mut server, above);
    server
        .conn_mut()
        .reset_stream(above, H3_REQUEST_CANCELLED)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(above, HttpResponse::Refused)]
    );

    server
        .conn_mut()
        .reset_stream(below, H3_REQUEST_CANCELLED)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(client.take_responses(), vec![(below, HttpResponse::Reset)]);
}

#[test]
/// RFC 9204 makes resetting a QPACK stream a connection error.
fn reset_qpack_stream_closes_with_closed_critical_stream() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let encoder = client.conn_mut().open_uni_stream().unwrap();
    // The QPACK encoder stream type.
    client
        .conn_mut()
        .send_stream(encoder, &[0x02], false)
        .unwrap();
    pump_h3(&mut client, &mut server);
    client.conn_mut().reset_stream(encoder, 0).unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    assert_eq!(
        server.next_request("/dns-query").err(),
        Some(H3Error::ClosedCriticalStream.into())
    );
    while let Some(dg) = server.take_datagram() {
        client.conn_mut().recv_copy(&dg).unwrap();
    }
    let close = client
        .conn_mut()
        .peer_close()
        .cloned()
        .expect("종료 사유가 오지 않았습니다");
    assert_eq!(close.error_code, H3Error::ClosedCriticalStream.code());
    assert_eq!(close.frame_type, None, "응용 계층 종료여야 합니다");
}

#[test]
fn http3_client_connection_error_reaches_the_server() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    send_second_control_stream(server.conn_mut());
    let mut rejected = None;
    while let Some(dg) = server.take_datagram() {
        if let Err(error) = client.recv_copy(&dg) {
            rejected = Some(error);
            break;
        }
    }
    assert_eq!(
        rejected,
        Some(H3Error::StreamCreation.into()),
        "두 번째 제어 스트림을 받아들였습니다"
    );
    assert!(client.conn().is_closed());

    while let Some(dg) = client.take_datagram() {
        server.conn_mut().recv_copy(&dg).unwrap();
    }
    let close = server
        .conn_mut()
        .peer_close()
        .cloned()
        .expect("종료 사유가 오지 않았습니다");
    assert_eq!(close.error_code, H3Error::StreamCreation.code());
    assert_eq!(close.frame_type, None, "응용 계층 종료여야 합니다");
}

#[test]
fn each_side_opens_only_its_control_stream() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let id = client.ask(b"\x00\x00 query").unwrap();
    pump_h3(&mut client, &mut server);
    server.answer(id, b"\x00\x00 answer", 0);
    pump_h3(&mut client, &mut server);
    assert_eq!(client.take_responses().len(), 1);

    assert_eq!(client.control.stream(), Some(2));
    assert_eq!(server.control.stream(), Some(3));
    assert_eq!(client.conn_mut().open_uni_stream(), Ok(6));
    assert_eq!(server.conn_mut().open_uni_stream(), Ok(7));
}

#[test]
fn a_response_holds_its_share_until_its_request_ends() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let budget = Arc::new(Budget::new(1 << 20));
    client.budget = budget.clone();
    let cancelled = client.ask(b"\x00\x00 query").unwrap();
    client
        .on_response(cancelled, unfinished_head(70_000), false)
        .unwrap();
    client
        .on_response(cancelled, vec![0x5a; 30_000], false)
        .unwrap();
    assert!(budget.used() >= 100_000);
    client.cancel(cancelled);
    assert_eq!(budget.used(), 0, "취소한 요청의 몫이 남았습니다");

    let answered = client.ask(b"\x00\x00 query").unwrap();
    assert_eq!(pump_h3(&mut client, &mut server).len(), 1);
    server.answer(answered, b"\x00\x00 answer", 0);
    pump_h3(&mut client, &mut server);
    assert!(budget.used() > 0, "가져가기 전에 답의 몫을 내려놓았습니다");
    assert_eq!(client.take_responses().len(), 1);
    assert_eq!(budget.used(), 0, "가져간 답의 몫이 남았습니다");
}

#[test]
fn stream_limit_queues_settings_behind_requests() {
    let mut server_tp = TransportParams::server_defaults();
    server_tp.initial_max_streams_uni = 0;
    let (mut client, mut server) = h3_pair_with_server_tp(None, None, server_tp);
    pump_h3(&mut client, &mut server);

    assert!(client.conn().is_handshake_complete());
    for expected in [0, 4] {
        assert_eq!(client.ask(b"\x00\x00 query"), Ok(expected));
    }
    assert_eq!(pump_h3(&mut client, &mut server).len(), 2);
    assert_eq!(client.control.stream(), Some(2));
    assert_eq!(client.conn_mut().open_uni_stream(), Ok(6));
    assert!(!client.conn().is_closed());
}

#[test]
fn one_byte_initial_stream_window_progresses_large_h3_request() {
    let mut server_tp = TransportParams::server_defaults();
    server_tp.initial_max_stream_data_bidi_remote = 1;
    let (mut client, mut server) = h3_pair_with_server_tp(None, None, server_tp);
    pump_h3(&mut client, &mut server);

    let mut dns = vec![0x5a; 4096];
    dns[..2].fill(0);
    let stream_id = client.ask(&dns).unwrap();
    assert_eq!(pump_h3(&mut client, &mut server), vec![(stream_id, dns)]);
    assert!(!client.conn().is_closed());
    assert!(!server.conn().is_closed());
}

#[test]
fn request_before_the_handshake_waits_for_its_keys() {
    let (mut client, mut server) = h3_pair();
    let dns = b"\x00\x00 early query";
    let id = client.ask(dns).unwrap();
    assert_eq!(pump_h3(&mut client, &mut server), vec![(id, dns.to_vec())]);
}

#[test]
fn h3_first_request_rides_zero_rtt() {
    let mut res = onetdns_tls::ServerResumption::secure_default();
    res.max_early_data = 0xffff_ffff;

    let (mut c1, mut s1) = h3_pair_with(Some(res.clone()), None);
    pump_h3(&mut c1, &mut s1);
    let sid = c1.ask(b"\x00\x00 warmup").unwrap();
    let r = pump_h3(&mut c1, &mut s1);
    assert_eq!(r.len(), 1);
    s1.answer(r[0].0, b"\x00\x00 warm-resp", 0);
    pump_h3(&mut c1, &mut s1);
    assert_eq!(c1.take_responses()[0].0, sid);
    let session = c1.conn_mut().take_new_session().expect("세션 티켓");
    assert_eq!(session.alpn.as_deref(), Some(b"h3".as_slice()));

    let (mut c2, mut s2) = h3_pair_with(Some(res), Some(session));
    assert!(c2.conn().can_send_early(), "재개 세션이면 0-RTT 가능");
    let dns = b"\x00\x00 zero-rtt h3 query";
    let sid2 = c2.ask(dns).unwrap();

    while let Some(dg) = c2.take_datagram() {
        s2.recv_copy(&dg).unwrap();
    }
    assert!(!s2.conn().is_handshake_complete(), "클라 Finished 전");
    let reqs = s2.take_requests();
    assert_eq!(reqs.len(), 1, "0-RTT로 H3 요청 도착");
    assert_eq!(reqs[0].1, dns);

    pump_h3(&mut c2, &mut s2);
    assert!(c2.conn().is_handshake_complete() && s2.conn().is_handshake_complete());
    assert!(c2.conn_mut().early_data_accepted());
    s2.answer(reqs[0].0, b"\x00\x00 zr-resp", 0);
    pump_h3(&mut c2, &mut s2);
    assert_eq!(
        c2.take_responses(),
        vec![(sid2, fresh(b"\x00\x00 zr-resp"))]
    );
}

#[test]
fn h3_zero_rtt_rejected_still_succeeds() {
    let mut res_a = onetdns_tls::ServerResumption::secure_default();
    res_a.max_early_data = 0xffff_ffff;
    let (mut c1, mut s1) = h3_pair_with(Some(res_a), None);
    pump_h3(&mut c1, &mut s1);
    let sid = c1.ask(b"\x00\x00 w").unwrap();
    let r = pump_h3(&mut c1, &mut s1);
    s1.answer(r[0].0, b"\x00\x00 wr", 0);
    pump_h3(&mut c1, &mut s1);
    let _ = c1.take_responses();
    let _ = sid;
    let session = c1.conn_mut().take_new_session().unwrap();

    let res_b = onetdns_tls::ServerResumption::secure_default();
    let (mut c2, mut s2) = h3_pair_with(Some(res_b), Some(session));
    assert!(c2.conn().can_send_early());
    let dns = b"\x00\x00 rejected early h3";
    let sid2 = c2.ask(dns).unwrap();
    let reqs = pump_h3(&mut c2, &mut s2);
    assert!(c2.conn().is_handshake_complete() && s2.conn().is_handshake_complete());
    assert!(!c2.conn_mut().early_data_accepted(), "0-RTT 거부");
    assert_eq!(reqs.len(), 1, "1-RTT 재전송으로 요청 도착");
    assert_eq!(reqs[0].1, dns);
    s2.answer(reqs[0].0, b"\x00\x00 ok", 0);
    pump_h3(&mut c2, &mut s2);
    let resps = c2.take_responses();
    assert_eq!(resps.len(), 1);
    assert_eq!(resps[0].0, sid2);
}

fn outcome(payload: Payload, frames: &[(u64, &[u8])]) -> Result<HttpResponse, String> {
    let share = Share::new(Arc::new(Budget::new(usize::MAX)));
    let mut buf = Buffer::adopt(share, message(frames)).unwrap();
    let mut asked = asked(payload);
    let read = asked.read(&mut buf);
    match read.and_then(|()| asked.end(buf.into_parts().0)) {
        Ok(response) => Ok(response),
        Err(Ends::Status(status)) => Ok(HttpResponse::Status(status)),
        Err(Ends::Connection(error)) => Err(format!("{error:?}")),
    }
}

const DNS: (&[u8], &[u8]) = (b"content-type", b"application/dns-message");

#[test]
fn a_response_is_what_its_final_head_says() {
    let dns: &[u8] = b"\x12\x34dns";
    let judged = |headers: &[(&[u8], &[u8])]| {
        let head = encoded_headers(headers);
        outcome(Payload::Dns, &[(FRAME_HEADERS, &head), (FRAME_DATA, dns)])
    };
    let age = |age| HttpResponse::Body {
        body: dns.to_vec(),
        age,
    };
    let ok = (&b":status"[..], &b"200"[..]);
    assert_eq!(judged(&[ok, DNS]), Ok(age(0)));
    assert_eq!(judged(&[ok, DNS, (b"age", b"250")]), Ok(age(250)));
    assert_eq!(judged(&[ok, DNS, (b"content-length", b"5")]), Ok(age(0)));
    let html = (&b"content-type"[..], &b"text/html"[..]);
    let page = Ok(HttpResponse::Status(200));
    assert_eq!(judged(&[ok, html]), page, "DNS 메시지가 아닌 본문");
    assert_eq!(
        judged(&[(b":status", b"503")]),
        Ok(HttpResponse::Status(503))
    );

    for (why, headers) in [
        (
            "선언보다 긴 본문",
            &[ok, DNS, (b"content-length", b"4")][..],
        ),
        ("선언보다 짧은 본문", &[ok, DNS, (b"content-length", b"6")]),
        ("상태가 둘", &[ok, ok, DNS]),
        ("상태가 없음", &[DNS]),
        ("잘못된 길이", &[ok, DNS, (b"content-length", b"+5")]),
        ("연결 헤더", &[ok, DNS, (b"connection", b"close")]),
        ("HTTP/3 에 없는 101", &[(b":status", b"101")]),
    ] {
        assert_eq!(judged(headers), Err("Message".into()), "{why}");
    }
}

#[test]
fn an_interim_response_comes_before_the_final_one() {
    let interim = encoded_headers(&[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")]);
    let head = encoded_headers(&[(b":status", b"200"), DNS]);
    let frames: [(u64, &[u8]); 3] = [
        (FRAME_HEADERS, &interim),
        (FRAME_HEADERS, &head),
        (FRAME_DATA, b"dns"),
    ];
    assert_eq!(outcome(Payload::Dns, &frames), Ok(fresh(b"dns")));
    let alone = outcome(Payload::Dns, &frames[..1]);
    assert_eq!(alone, Err("Message".into()), "최종 응답이 없습니다");
    let undecodable = outcome(Payload::Dns, &[(FRAME_HEADERS, &[0, 0, 0xff])]);
    assert_eq!(undecodable, Err("DecompressionFailed".into()));
}

#[test]
fn content_past_what_the_request_takes_breaks_the_connection() {
    let most = onetdns_http2::server::MAX_DNS_MESSAGE;
    let head = encoded_headers(&[(b":status", b"200"), DNS]);
    for (len, taken) in [(most, true), (most + 1, false)] {
        let content = vec![0; len];
        let frames: [(u64, &[u8]); 2] = [(FRAME_HEADERS, &head), (FRAME_DATA, &content)];
        assert_eq!(
            outcome(Payload::Dns, &frames).is_ok(),
            taken,
            "{len} 바이트"
        );
    }
    let head = encoded_headers(&[
        (b":status", b"200"),
        (b"content-type", b"message/ohttp-res"),
    ]);
    let content = vec![0; 4 * most];
    let frames: [(u64, &[u8]); 2] = [(FRAME_HEADERS, &head), (FRAME_DATA, &content)];
    assert_eq!(outcome(Payload::Ohttp, &frames), Ok(fresh(&content)));
    let as_dns = outcome(Payload::Dns, &frames);
    assert_eq!(
        as_dns,
        Ok(HttpResponse::Status(200)),
        "요청한 형식이 아닙니다"
    );
}

#[test]
fn a_page_is_refused_at_its_head() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let id = client.ask(b"\x00\x00 query").unwrap();
    pump_h3(&mut client, &mut server);
    let head = encoded_headers(&[(b":status", b"404"), (b"content-type", b"text/html")]);
    let mut page = message(&[(FRAME_HEADERS, &head)]);
    varint::write(&mut page, FRAME_DATA);
    varint::write(&mut page, 1 << 30);
    server.conn_mut().send_stream(id, &page, false).unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(client.take_responses(), [(id, HttpResponse::Status(404))]);
    assert!(!client.awaits_answer());
    assert_eq!(
        server.conn_mut().send_stream(id, b"<html>", false),
        Err(QuicError::StreamClosed),
        "본문을 그만 보내라고 하지 않았습니다"
    );
    assert!(!client.conn().is_closed() && !server.conn().is_closed());
}

#[test]
fn an_oblivious_message_goes_out_as_it_is() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    for payload in [Payload::Odoh, Payload::Ohttp] {
        let sealed = b"\x12\x34 sealed";
        let sent = client.send_request("relay.example", "/relay", sealed, payload);
        let sent = sent.unwrap();
        assert_eq!(
            pump_h3(&mut client, &mut server),
            [(sent, sealed.to_vec())],
            "{payload:?}"
        );
    }
}

#[test]
fn a_request_goes_under_its_own_head_whatever_went_before() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    for (authority, path, payload) in [
        ("dns.example", "/dns-query", Payload::Dns),
        ("dns.example", "/dns-query", Payload::Dns),
        ("dns.example", "/other", Payload::Dns),
        ("other.example", "/other", Payload::Dns),
        ("other.example", "/other", Payload::Odoh),
    ] {
        client
            .send_request(authority, path, b"query", payload)
            .unwrap();
        let sent = &client.head.as_ref().unwrap().section;
        assert_eq!(*sent, Head::new(payload, authority, path).section);
    }
}
