use super::*;
use crate::h3::client::H3_REQUEST_CANCELLED;
use crate::h3::message::MESSAGES_READ;
use crate::h3::testing::{
    blocked_section, h3_pair, pump_h3, request_without_path, send_second_control_stream,
};
use crate::h3::{H3Response, MAX_H3_CONNECTION_BUFFER};

#[test]
/// A request whose header section waits for QPACK entries is read again once they arrive, not on
/// every datagram: a peer holding a megabyte of such requests would make each datagram cost it.
fn a_blocked_request_is_read_again_once_its_entries_arrive() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let dns = b"\x00\x00 blocked";
    let (section, inserts) = blocked_section(&[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.example"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
    ]);
    let mut request = Vec::new();
    encode_frame(&mut request, FRAME_HEADERS, &section);
    encode_frame(&mut request, FRAME_DATA, dns);
    client.conn_mut().send_stream(0, &request, true).unwrap();
    while let Some(datagram) = client.next_datagram() {
        server.recv_datagram(&datagram).unwrap();
    }

    let read = MESSAGES_READ.with(std::cell::Cell::get);
    for _ in 0..3 {
        server.process_streams().unwrap();
    }
    assert_eq!(
        MESSAGES_READ.with(std::cell::Cell::get),
        read,
        "테이블이 따라잡기 전에는 막힌 요청을 다시 읽지 않아야 합니다"
    );

    server.qp.dec.on_encoder_stream(&inserts).unwrap();
    server.process_streams().unwrap();
    assert_eq!(MESSAGES_READ.with(std::cell::Cell::get), read + 1);
    assert_eq!(server.take_requests(), [(0, dns.to_vec())]);
}

#[test]
fn queued_requests_count_toward_in_progress_server_buffer_limit() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    server.ready.push(H3DnsRequest {
        stream_id: 100,
        wire: vec![0; MAX_H3_CONNECTION_BUFFER - 512],
        path: b"/dns-query".to_vec(),
    });

    client
        .send_request("dns.example", "/dns-query", &[0x5a; 1024])
        .unwrap();
    let mut rejected = false;
    while let Some(datagram) = client.next_datagram() {
        match server.recv_datagram(&datagram) {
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
fn retained_memory_counts_h3_capacity_after_clear() {
    let (_, mut server) = h3_pair();
    let baseline = server.retained_payload_bytes();
    server.requests.insert(
        0,
        ReqBuf {
            buf: vec![0; 4 * 1024],
            fin: false,
            done: false,
        },
    );
    let retained = server.retained_payload_bytes();
    assert!(retained >= baseline.saturating_add(4 * 1024));

    server.requests.get_mut(&0).unwrap().buf.clear();
    assert_eq!(server.retained_payload_bytes(), retained);
}

#[test]
/// RFC 9114 makes bad frame order an H3_FRAME_UNEXPECTED connection error, not a 400.
fn request_frame_order_violation_closes_the_connection() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let mut data_first = Vec::new();
    encode_frame(&mut data_first, FRAME_DATA, b"not a request");
    client.conn_mut().send_stream(0, &data_first, true).unwrap();
    let mut rejected = None;
    while let Some(dg) = client.next_datagram() {
        if let Err(error) = server.recv_datagram(&dg) {
            rejected = Some(error);
            break;
        }
    }
    assert_eq!(rejected, Some(H3Error::FrameUnexpected.into()));
    while let Some(dg) = server.next_datagram() {
        client.conn_mut().recv_datagram(&dg).unwrap();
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

    client
        .conn_mut()
        .send_stream(0, &request_without_path(), true)
        .unwrap();
    pump_h3(&mut client, &mut server);

    assert_eq!(client.take_responses(), vec![(0, H3Response::NotDns(400))]);
    assert!(!server.is_closed());
}

#[test]
/// A late reply to a stopped stream must be a stream error; as a connection error, the server
/// would drop the other queries on the connection.
fn stopped_request_stream_fails_alone() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let cancelled = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 cancelled")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 1);
    client
        .conn_mut()
        .stop_sending(cancelled, H3_REQUEST_CANCELLED);
    pump_h3(&mut client, &mut server);
    assert_eq!(
        server.send_response(cancelled, b"\x00\x00 late", 60),
        Err(QuicError::StreamClosed)
    );
    assert!(!server.is_closed());

    let next = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 next")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        server.take_requests(),
        vec![(next, b"\x00\x00 next".to_vec())]
    );
    server.send_response(next, b"\x00\x00 answer", 60).unwrap();
    pump_h3(&mut client, &mut server);
    assert!(client
        .take_responses()
        .contains(&(next, H3Response::Dns(b"\x00\x00 answer".to_vec()))));
}

#[test]
/// A request the client sent before it learned of the GOAWAY is not processed and is reported
/// to the client as such; the request the server had already taken is still answered.
fn go_away_names_the_first_request_not_seen() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let kept = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 kept")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 1);

    let raced = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 raced")
        .unwrap();
    server.go_away().unwrap();
    pump_h3(&mut client, &mut server);
    assert!(
        server.take_requests().is_empty(),
        "GOAWAY 뒤에 온 요청을 처리했습니다"
    );
    assert_eq!(
        client.take_responses(),
        vec![(raced, H3Response::Unanswered)]
    );

    server.send_response(kept, b"\x00\x00 kept", 0).unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(kept, H3Response::Dns(b"\x00\x00 kept".to_vec()))]
    );
    assert!(!client.is_closed() && !server.is_closed());
}

#[test]
/// A malformed request gets 400 on the spot. If the peer stopped that stream there is just
/// nowhere to send it, and failing recv_datagram would make the caller drop the connection.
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
    pump_h3(&mut client, &mut server);

    assert!(!server.is_closed());
    assert!(server.take_requests().is_empty());
}

#[test]
fn stopped_critical_stream_is_a_connection_error() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let id = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 query")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 1);

    let encoder = server.qp.enc_sid.expect("서버 인코더 스트림");
    client.conn_mut().stop_sending(encoder, 0);
    // The server's RESET_STREAM would end a critical stream for the client too, so only the
    // client's datagrams are relayed, to see the server's verdict alone.
    while let Some(dg) = client.next_datagram() {
        server.recv_datagram(&dg).unwrap();
    }
    // A new cache-control value goes into the dynamic table, so there is something for the encoder
    // stream.
    assert_eq!(
        server.send_response(id, b"\x00\x00 answer", 4242),
        Err(H3Error::ClosedCriticalStream.into())
    );
    assert!(
        server.is_closed(),
        "필수 스트림이 닫혔는데 연결을 닫지 않았습니다"
    );
    while let Some(dg) = server.next_datagram() {
        client.conn_mut().recv_datagram(&dg).unwrap();
    }
    assert_eq!(
        client.conn_mut().peer_close().map(|close| close.error_code),
        Some(H3Error::ClosedCriticalStream.code())
    );
}

#[test]
/// What this server answers depends on who asks, so a shared cache must not keep a DoH3 answer. A
/// value the encoder has never sent is a literal, which the static-only decoder reads.
fn doh3_answers_keep_out_of_shared_caches() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let id = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 query")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 1);

    server.send_response(id, b"\x00\x00 answer", 137).unwrap();
    while let Some(dg) = server.next_datagram() {
        client.conn_mut().recv_datagram(&dg).unwrap();
    }
    let (_, stream, _) = client
        .conn_mut()
        .take_readable()
        .into_iter()
        .find(|(stream_id, ..)| *stream_id == id)
        .expect("응답 스트림이 와야 합니다");
    let (_, section) = crate::h3::frames::parse_frames(&stream)
        .unwrap()
        .find(|(frame_type, _)| *frame_type == FRAME_HEADERS)
        .expect("응답에 HEADERS 프레임이 있어야 합니다");
    let mut decoder = crate::qpack::Decoder::new(0);
    let crate::qpack::DecodeResult::Done(fields) = decoder.decode_field_section(id, section) else {
        panic!("동적 테이블 없는 디코더가 읽어야 합니다");
    };
    assert_eq!(
        fields.get(b"cache-control"),
        Some(b"private, max-age=137".as_slice()),
        "HTTP/3 응답이 공유 캐시를 막고 신선도를 알려야 합니다: {fields:?}"
    );
}

#[test]
/// There is one control stream per connection, so a second one is H3_STREAM_CREATION_ERROR.
/// Dropping it silently would leave the peer waiting until its idle deadline.
fn http3_connection_error_reaches_the_peer() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    send_second_control_stream(client.conn_mut());
    let mut rejected = None;
    while let Some(dg) = client.next_datagram() {
        if let Err(error) = server.recv_datagram(&dg) {
            rejected = Some(error);
            break;
        }
    }
    assert_eq!(
        rejected,
        Some(H3Error::StreamCreation.into()),
        "두 번째 제어 스트림을 받아들였습니다"
    );
    assert!(server.is_closed());

    while let Some(dg) = server.next_datagram() {
        client.conn_mut().recv_datagram(&dg).unwrap();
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
/// A full send buffer can stall stream setup midway; an acknowledgment sent in that gap would
/// be read as the stream type.
fn decoder_instructions_wait_for_their_stream_type() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    server.qp.dec_sent = false;
    server.qp.dec.restore_decoder_stream(vec![0x01]);

    assert_eq!(server.qp.flush_decoder_stream(&mut server.conn), Ok(()));
    assert_eq!(server.qp.dec.take_decoder_stream(), vec![0x01]);
}

#[test]
/// When the peer's close arrives in the same packet as a request, the QUIC layer keeps the
/// request and closes. Closing ends every stream, so the request cannot be answered, and taking
/// it would waste a worker. A packet during the closing period gets only the close frame again.
fn closed_connection_leaves_pending_requests_alone() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    client
        .send_request("dns.example", "/dns-query", b"\x00\x00 pending")
        .unwrap();
    while let Some(dg) = client.next_datagram() {
        server.conn_mut().recv_datagram(&dg).unwrap();
    }
    server.conn_mut().close(H3Error::Internal.code(), "");
    while server.next_datagram().is_some() {}

    client
        .send_request("dns.example", "/dns-query", b"\x00\x00 late")
        .unwrap();
    while let Some(dg) = client.next_datagram() {
        assert_eq!(server.recv_datagram(&dg), Ok(()));
    }
    assert!(server.take_requests().is_empty());
    assert!(
        server.next_datagram().is_some(),
        "closing 기간에는 늦게 온 패킷에 종료 프레임으로 답해야 합니다"
    );
}
