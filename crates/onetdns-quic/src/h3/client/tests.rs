use super::*;
use crate::h3::control::QPACK_CAPACITY;
use crate::h3::frames::FRAME_GOAWAY;
use crate::h3::message::MESSAGES_READ;
use crate::h3::testing::{
    blocked_section, encoded_headers, h3_pair, h3_pair_with, h3_pair_with_server_tp, pump_h3,
    request_without_path, send_second_control_stream,
};
use crate::h3::{H3Connection, MAX_H3_CONNECTION_BUFFER};
use crate::params::TransportParams;
use crate::varint;

#[test]
/// A response whose header section waits for QPACK entries is read again once they arrive, not on
/// every datagram.
fn a_blocked_response_is_read_again_once_its_entries_arrive() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let id = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 query")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 1);

    let answer = b"\x00\x00 blocked answer";
    let (section, inserts) = blocked_section(&[
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
        (b"cache-control", b"max-age=60"),
    ]);
    let mut response = Vec::new();
    encode_frame(&mut response, FRAME_HEADERS, &section);
    encode_frame(&mut response, FRAME_DATA, answer);
    server.conn_mut().send_stream(id, &response, true).unwrap();
    while let Some(datagram) = server.next_datagram() {
        client.recv_datagram(&datagram).unwrap();
    }

    let read = MESSAGES_READ.with(std::cell::Cell::get);
    for _ in 0..3 {
        client.process_streams().unwrap();
    }
    assert_eq!(
        MESSAGES_READ.with(std::cell::Cell::get),
        read,
        "테이블이 따라잡기 전에는 막힌 응답을 다시 읽지 않아야 합니다"
    );

    client.qp.dec.on_encoder_stream(&inserts).unwrap();
    client.process_streams().unwrap();
    assert_eq!(MESSAGES_READ.with(std::cell::Cell::get), read + 1);
    assert_eq!(
        client.take_responses(),
        [(id, H3Response::Dns(answer.to_vec()))]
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
    let section = server
        .qp
        .encode_headers(&mut server.conn, &headers)
        .unwrap();
    let mut payload = Vec::new();
    encode_frame(&mut payload, FRAME_HEADERS, &section);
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
        !client.is_closed() && !server.is_closed(),
        "DNS 가 아닌 답 하나에 연결이 닫혔습니다"
    );

    server
        .send_response(answered, b"\x00\x00 answer", 0)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(answered, H3Response::Dns(b"\x00\x00 answer".to_vec()))]
    );
}

/// Stream IDs from Stream Cancellations on the peer's QPACK decoder stream. This encoder drops
/// those instructions, so the test reads them from the QUIC layer. With these small IDs each
/// one is a single byte.
fn cancelled_streams(conn: &mut Connection, decoder: u64) -> Vec<u64> {
    conn.take_readable()
        .into_iter()
        .filter(|(id, _, _)| *id == decoder)
        .flat_map(|(_, data, _)| data)
        .filter(|instruction| instruction & 0xc0 == 0x40)
        .map(|instruction| u64::from(instruction & 0x3f))
        .collect()
}

#[test]
/// The result is the final status, the rest of the body is refused with STOP_SENDING, data
/// arriving meanwhile is dropped, and a Stream Cancellation goes to the peer's encoder.
#[expect(clippy::too_many_lines)]
fn oversized_response_fails_only_that_request() {
    /// The server side goes through the QUIC layer only. Returns the stream IDs of Stream
    /// Cancellations the client sent meanwhile.
    fn relay(client: &mut H3Client, server: &mut H3Connection) -> Vec<u64> {
        let decoder = client.qp.dec_sid.expect("클라이언트 디코더 스트림");
        let mut cancelled = Vec::new();
        for _ in 0..30 {
            let mut moved = false;
            while let Some(dg) = server.next_datagram() {
                client.recv_datagram(&dg).unwrap();
                moved = true;
            }
            while let Some(dg) = client.next_datagram() {
                server.conn_mut().recv_datagram(&dg).unwrap();
                moved = true;
            }
            cancelled.extend(cancelled_streams(server.conn_mut(), decoder));
            if !moved {
                break;
            }
        }
        cancelled
    }

    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let stopped = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 stopped")
        .unwrap();
    let finished = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 finished")
        .unwrap();
    let oversized_dns = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 oversized")
        .unwrap();
    let ended = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 ended")
        .unwrap();
    let answered = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 answered")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 5);

    // Sends up to just below the limit first and the rest later. With a long rest, data past
    // the limit and FIN would reach the client before STOP_SENDING, so a short rest is sent
    // alone to put the crossing piece and FIN in one packet.
    let long_page = vec![b'x'; MAX_H3_STREAM_BUFFER + 4096];
    let short_page = vec![b'x'; MAX_H3_STREAM_BUFFER];
    let long_head = MAX_H3_STREAM_BUFFER - 1024;
    let short_head = MAX_H3_STREAM_BUFFER - 100;
    let html: &[u8] = b"text/html";
    let dns: &[u8] = b"application/dns-message";
    let mut tails = Vec::new();
    for (id, status, content_type, page, head_len, fin) in [
        (stopped, b"404", html, &long_page, long_head, false),
        (finished, b"503", html, &long_page, long_head, true),
        (oversized_dns, b"200", dns, &long_page, long_head, false),
        (ended, b"404", html, &short_page, short_head, true),
    ] {
        let headers: [(&[u8], &[u8]); 2] = [(b":status", status), (b"content-type", content_type)];
        let section = server
            .qp
            .encode_headers(&mut server.conn, &headers)
            .unwrap();
        let mut payload = Vec::new();
        encode_frame(&mut payload, FRAME_HEADERS, &section);
        encode_frame(&mut payload, FRAME_DATA, page);
        let tail = payload.split_off(head_len);
        server.conn_mut().send_stream(id, &payload, false).unwrap();
        tails.push((id, tail, fin));
    }
    pump_h3(&mut client, &mut server);
    assert!(client.take_responses().is_empty());
    let (_, short_tail, _) = tails.pop().expect("짧은 나머지");
    for (id, tail, fin) in tails {
        server.conn_mut().send_stream(id, &tail, fin).unwrap();
    }
    let mut cancelled = relay(&mut client, &mut server);
    server
        .conn_mut()
        .send_stream(ended, &short_tail, true)
        .unwrap();
    cancelled.extend(relay(&mut client, &mut server));

    let mut responses = client.take_responses();
    responses.sort_by_key(|(id, _)| *id);
    assert_eq!(
        responses,
        vec![
            (stopped, H3Response::NotDns(404)),
            (finished, H3Response::NotDns(503)),
            (oversized_dns, H3Response::NotDns(200)),
            (ended, H3Response::NotDns(404)),
        ]
    );
    assert!(
        !client.is_closed() && !server.is_closed(),
        "버퍼 상한을 넘은 응답에 연결이 닫혔습니다"
    );
    cancelled.sort_unstable();
    assert_eq!(
        cancelled,
        vec![stopped, finished, oversized_dns, ended],
        "읽기를 그만둔 스트림마다 Stream Cancellation 이 나가야 합니다"
    );
    assert_eq!(
        server.conn_mut().send_stream(stopped, b"more", false),
        Err(QuicError::StreamClosed),
        "남은 본문을 STOP_SENDING 으로 거절해야 합니다"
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
        vec![(answered, H3Response::Dns(b"\x00\x00 answer".to_vec()))]
    );
}

#[test]
/// Waiting for the deadline would hold the request that long. Frame layout errors and message
/// content errors get different codes.
fn malformed_response_is_reported_without_waiting_for_timeout() {
    let (mut client, _) = h3_pair();
    let mut data_first = Vec::new();
    encode_frame(&mut data_first, FRAME_DATA, b"not a response");
    assert_eq!(
        client.try_extract(0, data_first),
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
        client.try_extract(4, without_status),
        Err(H3Error::Message.into())
    );
}

#[test]
fn queued_responses_count_toward_in_progress_client_buffer_limit() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let stream_id = client
        .send_request("dns.example", "/dns-query", b"query")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests(), vec![(stream_id, b"query".to_vec())]);
    client.ready.push((
        100,
        H3Response::Dns(vec![0; MAX_H3_CONNECTION_BUFFER - 512]),
    ));

    server.send_response(stream_id, &[0x5a; 1024], 0).unwrap();
    let mut rejected = false;
    while let Some(datagram) = server.next_datagram() {
        match client.recv_datagram(&datagram) {
            Ok(()) => {}
            Err(error) if error == H3Error::ExcessiveLoad.into() => {
                rejected = true;
                break;
            }
            Err(error) => panic!("unexpected QUIC error: {error:?}"),
        }
    }
    assert!(rejected);
}

#[test]
/// A reset stream's header sections are never decoded, and without the notice the peer's
/// encoder cannot release the entries they reference. Checks both response and request streams.
fn reset_streams_cancel_their_field_sections() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let reset_response = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 reset")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 1);
    server
        .conn_mut()
        .send_reset_stream_for_test(reset_response, H3_REQUEST_CANCELLED);
    while let Some(dg) = server.next_datagram() {
        client.recv_datagram(&dg).unwrap();
    }
    assert_eq!(
        client.take_responses(),
        vec![(reset_response, H3Response::Unanswered)]
    );
    let client_decoder = client.qp.dec_sid.expect("클라이언트 디코더 스트림");
    while let Some(dg) = client.next_datagram() {
        server.conn_mut().recv_datagram(&dg).unwrap();
    }
    assert_eq!(
        cancelled_streams(server.conn_mut(), client_decoder),
        vec![reset_response],
        "끊긴 응답 스트림"
    );

    let reset_request = reset_response + 4;
    client
        .conn_mut()
        .send_stream(reset_request, &request_without_path()[..1], false)
        .unwrap();
    pump_h3(&mut client, &mut server);
    client
        .conn_mut()
        .send_reset_stream_for_test(reset_request, H3_REQUEST_CANCELLED);
    while let Some(dg) = client.next_datagram() {
        server.recv_datagram(&dg).unwrap();
    }
    let server_decoder = server.qp.dec_sid.expect("서버 디코더 스트림");
    while let Some(dg) = server.next_datagram() {
        client.conn_mut().recv_datagram(&dg).unwrap();
    }
    assert_eq!(
        cancelled_streams(client.conn_mut(), server_decoder),
        vec![reset_request],
        "끊긴 요청 스트림"
    );
    assert!(!client.is_closed() && !server.is_closed());
}

/// Announces any ID; `go_away` always names the first request stream not seen.
fn send_goaway(server: &mut H3Connection, first_unprocessed: u64) {
    let control = server.qp.ctrl_sid.expect("서버 제어 스트림");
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
        vec![(unprocessed, H3Response::Unanswered)]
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
        vec![(kept, H3Response::Dns(b"\x00\x00 kept".to_vec()))],
        "처리하지 않는다고 알린 요청의 결과가 두 번 나왔습니다"
    );
    assert!(!client.is_closed());
}

#[test]
/// The code RFC 9204 sets.
fn reset_qpack_stream_closes_with_closed_critical_stream() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let encoder = client.qp.enc_sid.expect("클라이언트 인코더 스트림");
    client.conn_mut().send_reset_stream_for_test(encoder, 0);
    let mut rejected = None;
    while let Some(dg) = client.next_datagram() {
        if let Err(error) = server.recv_datagram(&dg) {
            rejected = Some(error);
            break;
        }
    }
    assert_eq!(rejected, Some(H3Error::ClosedCriticalStream.into()));
    while let Some(dg) = server.next_datagram() {
        client.conn_mut().recv_datagram(&dg).unwrap();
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
    while let Some(dg) = server.next_datagram() {
        if let Err(error) = client.recv_datagram(&dg) {
            rejected = Some(error);
            break;
        }
    }
    assert_eq!(
        rejected,
        Some(H3Error::StreamCreation.into()),
        "두 번째 제어 스트림을 받아들였습니다"
    );
    assert!(client.is_closed());

    while let Some(dg) = client.next_datagram() {
        server.conn_mut().recv_datagram(&dg).unwrap();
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
fn h3_setup_stream_limit_queues_critical_stream_without_duplicate_reservations() {
    let mut server_tp = TransportParams::server_defaults();
    server_tp.initial_max_streams_uni = 2;
    let (mut client, mut server) = h3_pair_with_server_tp(None, None, server_tp);
    pump_h3(&mut client, &mut server);

    assert!(client.is_handshake_complete());
    assert_eq!(
        client.send_request("dns.example", "/dns-query", b"\x00\x00 query"),
        Ok(0)
    );
    assert!(!client.is_closed());
    assert!(client.setup_sent);
    assert_eq!(client.qp.ctrl_sid, Some(2));
    assert_eq!(client.qp.enc_sid, Some(6));
    assert_eq!(client.qp.dec_sid, Some(10));
    assert_eq!(client.next_bidi, 1);

    assert_eq!(
        client.send_request("dns.example", "/dns-query", b"\x00\x00 query"),
        Ok(4)
    );
    assert_eq!(client.qp.ctrl_sid, Some(2));
    assert_eq!(client.qp.enc_sid, Some(6));
    assert_eq!(client.qp.dec_sid, Some(10));
    assert_eq!(client.next_bidi, 2);
    assert!(!client.is_closed());
}

#[test]
fn one_byte_initial_stream_window_progresses_large_h3_request() {
    let mut server_tp = TransportParams::server_defaults();
    server_tp.initial_max_stream_data_bidi_remote = 1;
    let (mut client, mut server) = h3_pair_with_server_tp(None, None, server_tp);
    pump_h3(&mut client, &mut server);

    let dns = vec![0x5a; 4096];
    let stream_id = client
        .send_request("dns.example", "/dns-query", &dns)
        .unwrap();
    pump_h3(&mut client, &mut server);

    assert_eq!(server.take_requests(), vec![(stream_id, dns)]);
    assert!(!client.is_closed());
    assert!(!server.is_closed());
}

#[test]
fn h3_dynamic_qpack_roundtrip_and_ack() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());

    let dns1 = b"\x00\x00 first dns query bytes";
    let sid1 = client
        .send_request("dns.upstream.example", "/dns-query", dns1)
        .unwrap();
    pump_h3(&mut client, &mut server);
    let reqs = server.take_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].1, dns1);
    assert!(
        client.qpack_insert_count() > 0,
        "동적 테이블에 헤더가 삽입돼야(SETTINGS 교환 후)"
    );

    server
        .send_response(reqs[0].0, b"\x00\x00 answer-1", 0)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(sid1, H3Response::Dns(b"\x00\x00 answer-1".to_vec()))]
    );

    assert_eq!(
        client.qpack_known_received(),
        client.qpack_insert_count(),
        "Section Acknowledgment 수신"
    );

    let inserts_before = client.qpack_insert_count();
    let dns2 = b"\x00\x00 secnd dns query bytes";
    let sid2 = client
        .send_request("dns.upstream.example", "/dns-query", dns2)
        .unwrap();
    pump_h3(&mut client, &mut server);
    let reqs2 = server.take_requests();
    assert_eq!(reqs2.len(), 1);
    assert_eq!(reqs2[0].1, dns2);
    assert_eq!(
        client.qpack_insert_count(),
        inserts_before,
        "재사용: 새 삽입 없음"
    );

    server
        .send_response(reqs2[0].0, b"\x00\x00 answer-2", 0)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(sid2, H3Response::Dns(b"\x00\x00 answer-2".to_vec()))]
    );
}

#[test]
/// Inserting before the peer announces a table capacity would send instructions it cannot hold.
/// The server sends settings as soon as 1-RTT keys exist, so requests queued before the
/// handshake set this up.
fn h3_request_before_settings_is_static_only() {
    let (mut client, mut server) = h3_pair();
    let dns = b"\x00\x00 early static query";
    client.send_request("h.example", "/dns-query", dns).unwrap();
    assert_eq!(client.qpack_insert_count(), 0);

    pump_h3(&mut client, &mut server);
    let reqs = server.take_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].1, dns);
}

#[test]
/// A client that remembers the previous connection's settings inserts into the dynamic table in
/// 0-RTT. If the server opened the acknowledgment stream only after the handshake, the
/// acknowledgments would have nowhere to go and the connection would fail.
fn zero_rtt_qpack_inserts_are_acknowledged_before_the_handshake_ends() {
    let mut res = onetdns_tls::ServerResumption::secure_default();
    res.max_early_data = 0xffff_ffff;
    let (mut c1, mut s1) = h3_pair_with(Some(res.clone()), None);
    pump_h3(&mut c1, &mut s1);
    c1.send_request("dns.example", "/dns-query", b"\x00\x00 warmup")
        .unwrap();
    pump_h3(&mut c1, &mut s1);
    let session = c1
        .conn_mut()
        .take_new_sessions()
        .into_iter()
        .next()
        .expect("세션 티켓");

    let (mut c2, mut s2) = h3_pair_with(Some(res), Some(session));
    c2.qp.enc.set_peer_max_capacity(QPACK_CAPACITY as usize);
    let dns = b"\x00\x00 zero-rtt dynamic query";
    let sid = c2.send_request("dns.example", "/dns-query", dns).unwrap();
    assert!(c2.can_send_early());
    assert!(
        c2.qpack_insert_count() > 0,
        "기억한 설정으로 동적 테이블에 넣어야 합니다"
    );

    while let Some(dg) = c2.next_datagram() {
        s2.recv_datagram(&dg).unwrap();
    }
    assert!(!s2.is_handshake_complete(), "클라이언트 Finished 전");
    let reqs = s2.take_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].1, dns);

    while let Some(dg) = s2.next_datagram() {
        c2.recv_datagram(&dg).unwrap();
    }
    assert!(!s2.is_handshake_complete());
    assert!(c2.conn_mut().early_data_accepted());
    assert_eq!(
        c2.qpack_known_received(),
        c2.qpack_insert_count(),
        "서버의 첫 응답에 확인 지시가 실려야 합니다"
    );

    pump_h3(&mut c2, &mut s2);
    s2.send_response(sid, b"\x00\x00 answer", 0).unwrap();
    pump_h3(&mut c2, &mut s2);
    assert_eq!(
        c2.take_responses(),
        vec![(sid, H3Response::Dns(b"\x00\x00 answer".to_vec()))]
    );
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
    let session = c1
        .conn_mut()
        .take_new_sessions()
        .into_iter()
        .next()
        .expect("세션 티켓");
    assert_eq!(session.alpn.as_deref(), Some(b"h3".as_slice()));

    let (mut c2, mut s2) = h3_pair_with(Some(res), Some(session));
    assert!(c2.can_send_early(), "재개 세션이면 0-RTT 가능");
    let dns = b"\x00\x00 zero-rtt h3 query";
    let sid2 = c2.send_request("dns.example", "/dns-query", dns).unwrap();

    while let Some(dg) = c2.next_datagram() {
        s2.recv_datagram(&dg).unwrap();
    }
    assert!(!s2.is_handshake_complete(), "클라 Finished 전");
    let reqs = s2.take_requests();
    assert_eq!(reqs.len(), 1, "0-RTT로 H3 요청 도착");
    assert_eq!(reqs[0].1, dns);

    pump_h3(&mut c2, &mut s2);
    assert!(c2.is_handshake_complete() && s2.is_handshake_complete());
    assert!(c2.conn_mut().early_data_accepted());
    s2.send_response(reqs[0].0, b"\x00\x00 zr-resp", 0).unwrap();
    pump_h3(&mut c2, &mut s2);
    assert_eq!(
        c2.take_responses(),
        vec![(sid2, H3Response::Dns(b"\x00\x00 zr-resp".to_vec()))]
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
    let session = c1
        .conn_mut()
        .take_new_sessions()
        .into_iter()
        .next()
        .unwrap();

    let res_b = onetdns_tls::ServerResumption::secure_default();
    let (mut c2, mut s2) = h3_pair_with(Some(res_b), Some(session));
    assert!(c2.can_send_early());
    let dns = b"\x00\x00 rejected early h3";
    let sid2 = c2.send_request("dns.example", "/dns-query", dns).unwrap();
    pump_h3(&mut c2, &mut s2);
    assert!(c2.is_handshake_complete() && s2.is_handshake_complete());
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
