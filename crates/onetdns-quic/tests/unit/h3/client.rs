use super::*;
use crate::h3::frames::{encode_frame, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS};
use crate::h3::testing::{
    encoded_headers, fresh, h3_pair, h3_pair_with, h3_pair_with_server_tp, pump_h3,
    send_second_control_stream,
};
use crate::h3::H3Connection;
use crate::params::TransportParams;
use crate::varint;

impl H3Client {
    /// Sends `message` as it is as a request on a new stream, for tests of the requests a server
    /// refuses, which `send_request` does not make.
    pub(crate) fn send_raw_request(&mut self, message: &[u8]) -> Result<u64, QuicError> {
        let id = self.next_bidi << 2;
        self.conn.send_stream(id, message, true)?;
        self.next_bidi += 1;
        self.in_flight.insert(id);
        Ok(id)
    }

    /// Every result [`H3Client::next_response`] would give.
    pub(crate) fn take_responses(&mut self) -> Vec<(u64, H3Response)> {
        std::iter::from_fn(|| self.next_response()).collect()
    }

    /// The next datagram in a buffer of its own.
    pub(crate) fn take_datagram(&mut self) -> Option<Vec<u8>> {
        self.conn.take_datagram()
    }

    /// Takes a copy of `dg` in, so the caller keeps it as it was.
    pub(crate) fn recv_copy(&mut self, dg: &[u8]) -> Result<(), QuicError> {
        self.recv_datagram(&mut dg.to_vec())
    }
}

#[test]
fn a_request_goes_out_with_transaction_id_0() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let stream = client
        .send_request("dns.example", "/dns-query", b"\x12\x34 query")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        server.take_requests(),
        vec![(stream, b"\x00\x00 query".to_vec())]
    );
}

#[test]
/// The queue of results gives back the room a burst took once they are taken.
fn ready_responses_give_back_their_room_after_a_peak() {
    const REQUESTS: usize = 64;
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    for _ in 0..REQUESTS {
        client
            .send_request("dns.example", "/dns-query", b"\x00\x00 query")
            .unwrap();
    }
    pump_h3(&mut client, &mut server);
    for (id, _) in server.take_requests() {
        server.send_response(id, b"\x00\x00 answer", 60).unwrap();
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
/// A 404 only means that request failed; closing the connection would lose its other requests.
fn answer_without_a_dns_message_keeps_the_connection() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let refused = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 refused")
        .unwrap();
    let answered = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 answered")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 2);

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
        vec![(refused, H3Response::NotDns(404))]
    );
    assert!(
        !client.conn().is_closed() && !server.conn().is_closed(),
        "DNS 가 아닌 답 하나에 연결이 닫혔습니다"
    );

    server
        .send_response(answered, b"\x00\x00 answer", 0)
        .unwrap();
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
    let answered = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 answered")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 1);

    let page = |status: &[u8], content_type: &[u8]| {
        let headers: [(&[u8], &[u8]); 2] = [(b":status", status), (b"content-type", content_type)];
        let mut payload = Vec::new();
        encode_frame(&mut payload, FRAME_HEADERS, &encoded_headers(&headers));
        encode_frame(&mut payload, FRAME_DATA, &[b'x'; 4 * BUDGET]);
        payload
    };
    let mut head_only = Vec::new();
    varint::write(&mut head_only, FRAME_HEADERS);
    varint::write(&mut head_only, 8 * BUDGET as u64);
    head_only.resize(head_only.len() + 2 * BUDGET, 0);
    for (response, fin) in [
        (page(b"404", b"text/html"), false),
        (page(b"200", b"application/dns-message"), true),
        (head_only, false),
    ] {
        let id = client
            .send_request("dns.example", "/dns-query", b"\x00\x00 query")
            .unwrap();
        pump_h3(&mut client, &mut server);
        assert_eq!(server.take_requests().len(), 1);
        server.conn_mut().send_stream(id, &response, fin).unwrap();
        pump_h3(&mut client, &mut server);
        assert_eq!(client.take_responses(), vec![(id, H3Response::NoRoom)]);
        assert_eq!(budget.used(), 0, "끝난 응답의 몫이 남았습니다");
        if !fin {
            assert_eq!(
                server.conn_mut().send_stream(id, b"more", false),
                Err(QuicError::StreamClosed),
                "남은 응답을 STOP_SENDING 으로 거절해야 합니다"
            );
        }
    }

    let ended = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 query")
        .unwrap();
    let mut first = page(b"404", b"text/html");
    let rest = first.split_off(100);
    client.on_response(ended, first, false).unwrap();
    client.on_response(ended, rest, true).unwrap();
    assert_eq!(client.take_responses(), vec![(ended, H3Response::NoRoom)]);

    assert!(
        !client.conn().is_closed() && !server.conn().is_closed(),
        "예산을 넘은 응답에 연결이 닫혔습니다"
    );
    assert!(
        client.resp.is_empty(),
        "끝난 응답 스트림의 상태가 남았습니다"
    );
    server
        .send_response(answered, b"\x00\x00 answer", 0)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(answered, fresh(b"\x00\x00 answer"))]
    );
}

#[test]
/// Waiting for the deadline would hold the request that long. Frame layout errors and message
/// content errors get different codes.
fn malformed_response_is_reported_without_waiting_for_timeout() {
    let (mut client, _) = h3_pair();
    client.in_flight.extend([0, 4]);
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
/// Answers come only to requests this side sent, so however many arrive before the caller takes
/// them, their number does not close the connection.
fn many_answers_arriving_at_once_keep_the_connection() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let requests = 2 * TransportParams::server_defaults().initial_max_streams_bidi;
    server.conn_mut().allow_peer_streams(requests);
    pump_h3(&mut client, &mut server);
    for _ in 0..requests {
        client
            .send_request("dns.example", "/dns-query", b"\x00\x00 query")
            .unwrap();
    }
    pump_h3(&mut client, &mut server);
    let asked = server.take_requests();
    assert_eq!(
        asked.len() as u64,
        requests,
        "대조군이 무효입니다. 서버가 요청을 모두 받지 못했습니다"
    );
    for (stream, _) in asked {
        server.send_response(stream, b"\x00\x00 answer", 0).unwrap();
    }
    pump_h3(&mut client, &mut server);
    assert!(
        !client.conn().is_closed(),
        "쌓인 답의 수 때문에 연결이 닫혔습니다"
    );
    assert_eq!(client.take_responses().len() as u64, requests);
}

#[test]
/// A reset fails only its own request. Only H3_REQUEST_REJECTED says the server did not act on
/// the request, so only that one may go again.
fn a_reset_request_says_whether_the_server_processed_it() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let cancelled = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 cancelled")
        .unwrap();
    let rejected = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 rejected")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 2);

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
            (cancelled, H3Response::Reset),
            (rejected, H3Response::Unprocessed)
        ]
    );
    assert!(!client.conn().is_closed() && !server.conn().is_closed());
}

#[test]
/// The server learns it need not answer, and a response already on its way is dropped. Nothing is
/// kept for the request meanwhile: a server that never ends its streams would grow it per query.
fn a_cancelled_request_asks_the_server_to_stop_and_gives_no_result() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let unanswered = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 unanswered")
        .unwrap();
    let late = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 late")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 2);

    server.send_response(late, b"\x00\x00 answer", 0).unwrap();
    client.cancel(unanswered);
    client.cancel(late);
    assert!(client.resp.is_empty(), "취소한 요청의 상태가 남았습니다");
    pump_h3(&mut client, &mut server);
    assert!(
        server
            .send_response(unanswered, b"\x00\x00 answer", 0)
            .is_err(),
        "서버가 취소를 받지 못했습니다"
    );
    pump_h3(&mut client, &mut server);
    assert_eq!(client.take_responses(), []);
    assert!(!client.conn().is_closed() && !server.conn().is_closed());
}

#[test]
/// A request cancelled before it went out never reaches the server.
fn a_request_cancelled_before_it_is_sent_never_reaches_the_server() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let cancelled = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 cancelled")
        .unwrap();
    client.cancel(cancelled);
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests(), []);
    assert!(!client.conn().is_closed() && !server.conn().is_closed());
}

/// Announces any ID; `go_away` always names the first request stream not seen.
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
/// Requests at or above the announced ID are reported at once so they can be retried elsewhere;
/// earlier ones still get their answers.
fn goaway_refuses_new_and_unprocessed_requests() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let kept = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 kept")
        .unwrap();
    let unprocessed = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 unprocessed")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 2);

    send_goaway(&mut server, unprocessed);
    pump_h3(&mut client, &mut server);
    assert!(client.is_going_away());
    assert_eq!(
        client.take_responses(),
        vec![(unprocessed, H3Response::Unprocessed)]
    );
    assert_eq!(
        client.send_request("dns.example", "/dns-query", b"\x00\x00 late"),
        Err(QuicError::GoingAway)
    );

    server.send_response(kept, b"\x00\x00 kept", 0).unwrap();
    server
        .send_response(unprocessed, b"\x00\x00 contradicts goaway", 0)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(kept, fresh(b"\x00\x00 kept"))],
        "처리하지 않는다고 알린 요청의 결과가 두 번 나왔습니다"
    );
    assert!(!client.conn().is_closed());
}

#[test]
/// GOAWAY speaks only for the requests at or above its ID: one above it is unprocessed even when
/// its reset comes with the GOAWAY, and one below it that the server resets may have been acted on.
fn a_reset_under_a_goaway_keeps_its_own_verdict() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let below = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 below")
        .unwrap();
    let above = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 above")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 2);

    send_goaway(&mut server, above);
    server
        .conn_mut()
        .reset_stream(above, H3_REQUEST_CANCELLED)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(above, H3Response::Unprocessed)]
    );

    server
        .conn_mut()
        .reset_stream(below, H3_REQUEST_CANCELLED)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(client.take_responses(), vec![(below, H3Response::Reset)]);
}

#[test]
/// This side opens no QPACK stream, but a peer may, and RFC 9204 makes resetting one a connection
/// error.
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
    let mut rejected = None;
    while let Some(dg) = client.take_datagram() {
        if let Err(error) = server.recv_copy(&dg) {
            rejected = Some(error);
            break;
        }
    }
    assert_eq!(rejected, Some(H3Error::ClosedCriticalStream.into()));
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
/// Without it the upstream would hold the connection until its idle deadline.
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
    let id = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 query")
        .unwrap();
    pump_h3(&mut client, &mut server);
    server.send_response(id, b"\x00\x00 answer", 0).unwrap();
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
    let cancelled = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 query")
        .unwrap();
    client
        .on_response(cancelled, vec![0x5a; 70_000], false)
        .unwrap();
    client
        .on_response(cancelled, vec![0x5a; 30_000], false)
        .unwrap();
    assert!(budget.used() >= 100_000);
    client.cancel(cancelled);
    assert_eq!(budget.used(), 0, "취소한 요청의 몫이 남았습니다");

    let answered = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 query")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 1);
    server
        .send_response(answered, b"\x00\x00 answer", 0)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert!(budget.used() > 0, "가져가기 전에 답의 몫을 내려놓았습니다");
    assert_eq!(client.take_responses().len(), 1);
    assert_eq!(budget.used(), 0, "가져간 답의 몫이 남았습니다");
}

#[test]
/// A server that allows no unidirectional stream holds SETTINGS in the send queue. Requests still
/// go out, and no second control stream is opened for them.
fn stream_limit_queues_settings_behind_requests() {
    let mut server_tp = TransportParams::server_defaults();
    server_tp.initial_max_streams_uni = 0;
    let (mut client, mut server) = h3_pair_with_server_tp(None, None, server_tp);
    pump_h3(&mut client, &mut server);

    assert!(client.conn().is_handshake_complete());
    for expected in [0, 4] {
        assert_eq!(
            client.send_request("dns.example", "/dns-query", b"\x00\x00 query"),
            Ok(expected)
        );
    }
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 2);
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
    let stream_id = client
        .send_request("dns.example", "/dns-query", &dns)
        .unwrap();
    pump_h3(&mut client, &mut server);

    assert_eq!(server.take_requests(), vec![(stream_id, dns)]);
    assert!(!client.conn().is_closed());
    assert!(!server.conn().is_closed());
}

#[test]
/// The request waits for 1-RTT keys rather than failing.
fn request_before_the_handshake_waits_for_its_keys() {
    let (mut client, mut server) = h3_pair();
    let dns = b"\x00\x00 early query";
    let id = client
        .send_request("dns.example", "/dns-query", dns)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests(), vec![(id, dns.to_vec())]);
}

#[test]
fn h3_first_request_rides_zero_rtt() {
    let mut res = onetdns_tls::ServerResumption::secure_default();
    res.max_early_data = 0xffff_ffff;

    let (mut c1, mut s1) = h3_pair_with(Some(res.clone()), None);
    pump_h3(&mut c1, &mut s1);
    let sid = c1
        .send_request("dns.example", "/dns-query", b"\x00\x00 warmup")
        .unwrap();
    pump_h3(&mut c1, &mut s1);
    let r = s1.take_requests();
    assert_eq!(r.len(), 1);
    s1.send_response(r[0].0, b"\x00\x00 warm-resp", 0).unwrap();
    pump_h3(&mut c1, &mut s1);
    assert_eq!(c1.take_responses()[0].0, sid);
    let session = c1.conn_mut().take_new_session().expect("세션 티켓");
    assert_eq!(session.alpn.as_deref(), Some(b"h3".as_slice()));

    let (mut c2, mut s2) = h3_pair_with(Some(res), Some(session));
    assert!(c2.conn().can_send_early(), "재개 세션이면 0-RTT 가능");
    let dns = b"\x00\x00 zero-rtt h3 query";
    let sid2 = c2.send_request("dns.example", "/dns-query", dns).unwrap();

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
    s2.send_response(reqs[0].0, b"\x00\x00 zr-resp", 0).unwrap();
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
    let sid = c1
        .send_request("dns.example", "/dns-query", b"\x00\x00 w")
        .unwrap();
    pump_h3(&mut c1, &mut s1);
    let r = s1.take_requests();
    s1.send_response(r[0].0, b"\x00\x00 wr", 0).unwrap();
    pump_h3(&mut c1, &mut s1);
    let _ = c1.take_responses();
    let _ = sid;
    let session = c1.conn_mut().take_new_session().unwrap();

    let res_b = onetdns_tls::ServerResumption::secure_default();
    let (mut c2, mut s2) = h3_pair_with(Some(res_b), Some(session));
    assert!(c2.conn().can_send_early());
    let dns = b"\x00\x00 rejected early h3";
    let sid2 = c2.send_request("dns.example", "/dns-query", dns).unwrap();
    pump_h3(&mut c2, &mut s2);
    assert!(c2.conn().is_handshake_complete() && s2.conn().is_handshake_complete());
    assert!(!c2.conn_mut().early_data_accepted(), "0-RTT 거부");
    let reqs = s2.take_requests();
    assert_eq!(reqs.len(), 1, "1-RTT 재전송으로 요청 도착");
    assert_eq!(reqs[0].1, dns);
    s2.send_response(reqs[0].0, b"\x00\x00 ok", 0).unwrap();
    pump_h3(&mut c2, &mut s2);
    let resps = c2.take_responses();
    assert_eq!(resps.len(), 1);
    assert_eq!(resps[0].0, sid2);
}
