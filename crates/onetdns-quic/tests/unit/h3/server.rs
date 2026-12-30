use super::*;
use crate::h3::frames::{FRAME_DATA, FRAME_HEADERS};
use crate::h3::testing::{
    fresh, h3_pair, h3_pair_with_server_tp, h3_params, pump_h3, request_without_path,
    send_second_control_stream,
};
use crate::h3::H3Response;
use crate::params::TransportParams;

impl H3Connection {
    /// Every request [`H3Connection::next_request`] would give, as (stream, DNS query).
    pub(crate) fn take_requests(&mut self) -> Vec<(u64, Vec<u8>)> {
        std::iter::from_fn(|| self.next_request())
            .map(|r| (r.stream_id, r.into_wire()))
            .collect()
    }

    /// The next datagram in a buffer of its own.
    pub(crate) fn take_datagram(&mut self) -> Option<Vec<u8>> {
        self.conn.take_datagram()
    }

    /// Takes a copy of `dg` in, so the caller keeps it as it was.
    pub(crate) fn recv_copy(&mut self, dg: &[u8]) -> Result<(), QuicError> {
        self.recv_datagram(&mut dg.to_vec(), usize::MAX)
    }
}

#[test]
/// This side allows no QPACK table, so a request that refers to one cannot be decoded, which RFC
/// 9204 makes a connection error.
fn a_request_that_refers_to_the_table_closes_the_connection() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let mut request = Vec::new();
    // An indexed line from the dynamic table.
    encode_frame(&mut request, FRAME_HEADERS, &[0x00, 0x00, 0x80]);
    encode_frame(&mut request, FRAME_DATA, b"\x00\x00 query");
    client.conn_mut().send_stream(0, &request, true).unwrap();
    let mut rejected = None;
    while let Some(dg) = client.take_datagram() {
        if let Err(error) = server.recv_copy(&dg) {
            rejected = Some(error);
            break;
        }
    }
    assert_eq!(rejected, Some(H3Error::DecompressionFailed.into()));
}

#[test]
/// HTTP/3 reads request data from its stream as it arrives, but what it keeps of requests that have
/// not ended still counts against the window, as unread stream data does.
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
        .send_stream(0, &[0x5a; 2000], false)
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.untaken_stream_bytes(), 2000);

    server.allow_peer_data(window);
    client
        .conn_mut()
        .send_stream(4, &[0x5a; 4000], false)
        .unwrap();
    pump_h3(&mut client, &mut server);
    let untaken = server.untaken_stream_bytes();
    assert!(
        untaken <= window,
        "끝나지 않은 요청이 창 {window}바이트를 넘어 {untaken}바이트 들어왔습니다"
    );
}

#[test]
/// The request it came in takes part of the room too, so a short header list on a long body may not
/// fit either.
fn a_request_whose_header_list_outgrows_the_room_is_rejected_unprocessed() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let request = |pad: &[u8], body: &[u8]| {
        encode_message(
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"dns.example"),
                (b":path", b"/dns-query"),
                (b"content-type", b"application/dns-message"),
                (b"x-pad", pad),
            ],
            body,
        )
    };
    let long_head = request(&[b'a'; 4000], b"\x00\x00 query");
    let long_body = request(b"a", &[0; 900]);
    for (id, request, room) in [
        (0, &long_head, 1000),
        (4, &long_body, 1000),
        (8, &long_head, usize::MAX),
    ] {
        client.conn_mut().send_stream(id, request, true).unwrap();
        while let Some(dg) = client.take_datagram() {
            server.recv_datagram(&mut dg.clone(), room).unwrap();
        }
        while let Some(dg) = server.take_datagram() {
            client.conn_mut().recv_copy(&dg).unwrap();
        }
    }
    assert_eq!(
        client.conn_mut().take_resets(),
        vec![(0, H3_REQUEST_REJECTED), (4, H3_REQUEST_REJECTED)]
    );
    assert_eq!(
        server.take_requests(),
        vec![(8, b"\x00\x00 query".to_vec())]
    );
    assert!(!server.is_closed());
}

#[test]
fn a_rejected_header_list_gives_its_buffer_back() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let mut request = Vec::new();
    // Each byte names a whole line of the static table.
    let mut section = vec![0, 0];
    section.extend([0xc0 | 20; 2000]);
    encode_frame(&mut request, FRAME_HEADERS, &section);
    client.conn_mut().send_stream(0, &request, true).unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_datagram(&mut dg.clone(), 1000).unwrap();
    }
    assert_eq!(server.head.retained_bytes(), 0);
    assert!(server.take_requests().is_empty());
}

#[test]
/// A request counts by the capacity of its buffer while it arrives, and stops counting once its
/// stream is reset or the request is taken.
fn retained_memory_counts_a_request_until_it_is_reset_or_taken() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let id = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 query")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert!(server.held > 0);
    assert_eq!(server.take_requests().len(), 1);
    assert_eq!(
        (server.buffered, server.held),
        (0, 0),
        "꺼낸 요청이 남았습니다"
    );

    let baseline = server.retained_payload_bytes();
    let unfinished = id + 4;
    for _ in 0..2 {
        client
            .conn_mut()
            .send_stream(unfinished, &[0x5a; 3 * 1024], false)
            .unwrap();
        pump_h3(&mut client, &mut server);
    }
    let capacity = server.requests[&unfinished].capacity();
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
}

#[test]
/// The queue of finished requests gives back the room a burst took once they are taken.
fn ready_requests_give_back_their_room_after_a_peak() {
    const REQUESTS: usize = 64;
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    for _ in 0..REQUESTS {
        client
            .send_request("dns.example", "/dns-query", b"\x00\x00 query")
            .unwrap();
    }
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), REQUESTS);
    let capacity = server.ready.capacity();
    assert!(
        capacity <= 4 * 2,
        "요청 대기열이 정점의 자리 {capacity}칸을 쥐고 있습니다"
    );
}

#[test]
/// What each request stream makes HTTP/3 keep, beyond what its QUIC stream does, is at least what
/// [`H3Connection::PEER_STREAM_BYTES`] adds to [`Connection::PEER_STREAM_BYTES`].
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
/// RFC 9114 makes bad frame order an H3_FRAME_UNEXPECTED connection error, not a 400.
fn request_frame_order_violation_closes_the_connection() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let mut data_first = Vec::new();
    encode_frame(&mut data_first, FRAME_DATA, b"not a request");
    client.conn_mut().send_stream(0, &data_first, true).unwrap();
    let mut rejected = None;
    while let Some(dg) = client.take_datagram() {
        if let Err(error) = server.recv_copy(&dg) {
            rejected = Some(error);
            break;
        }
    }
    assert_eq!(rejected, Some(H3Error::FrameUnexpected.into()));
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
        vec![(stream, H3Response::NotDns(400))]
    );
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
        .contains(&(next, fresh(b"\x00\x00 answer"))));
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
        vec![(raced, H3Response::Unprocessed)]
    );

    server.send_response(kept, b"\x00\x00 kept", 0).unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(
        client.take_responses(),
        vec![(kept, fresh(b"\x00\x00 kept"))]
    );
    assert!(!client.conn().is_closed() && !server.is_closed());
}

#[test]
/// RFC 9114 has the server cancel the requests its GOAWAY refused, freeing their streams.
fn requests_refused_by_go_away_are_rejected() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    server.go_away().unwrap();
    let raced = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 raced")
        .unwrap();
    while let Some(datagram) = client.take_datagram() {
        server.recv_copy(&datagram).unwrap();
    }
    while let Some(datagram) = server.take_datagram() {
        client.conn_mut().recv_copy(&datagram).unwrap();
    }
    assert_eq!(
        client.conn_mut().take_resets(),
        vec![(raced, H3_REQUEST_REJECTED)]
    );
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
fn stopped_control_stream_is_a_connection_error() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);

    let control = server.control.stream().expect("서버 제어 스트림");
    client.conn_mut().stop_sending(control, 0);
    // The server's RESET_STREAM would end a critical stream for the client too, so only the
    // client's datagrams are relayed, to see the server's verdict alone.
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    assert_eq!(server.go_away(), Err(H3Error::ClosedCriticalStream.into()));
    assert!(
        server.is_closed(),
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
/// What this server answers depends on who asks, so a shared cache must not keep a DoH3 answer.
fn doh3_answers_keep_out_of_shared_caches() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    let id = client
        .send_request("dns.example", "/dns-query", b"\x00\x00 query")
        .unwrap();
    pump_h3(&mut client, &mut server);
    assert_eq!(server.take_requests().len(), 1);

    server.send_response(id, b"\x00\x00 answer", 137).unwrap();
    while let Some(dg) = server.take_datagram() {
        client.conn_mut().recv_copy(&dg).unwrap();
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
    let mut fields = onetdns_http2::Fields::default();
    crate::qpack::decode(section, &mut fields, |_| true).expect("응답 헤더를 읽어야 합니다");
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
    while let Some(dg) = client.take_datagram() {
        if let Err(error) = server.recv_copy(&dg) {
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
/// When the peer's close arrives in the same packet as a request, the QUIC layer keeps the
/// request and closes. Closing ends every stream, so the request cannot be answered, and taking
/// it would waste a worker. A packet during the closing period gets only the close frame again.
fn closed_connection_leaves_pending_requests_alone() {
    let (mut client, mut server) = h3_pair();
    pump_h3(&mut client, &mut server);
    client
        .send_request("dns.example", "/dns-query", b"\x00\x00 pending")
        .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.conn_mut().recv_copy(&dg).unwrap();
    }
    server.conn_mut().close(H3Error::Internal.code(), "");
    while server.take_datagram().is_some() {}

    client
        .send_request("dns.example", "/dns-query", b"\x00\x00 late")
        .unwrap();
    while let Some(dg) = client.take_datagram() {
        assert_eq!(server.recv_copy(&dg), Ok(()));
    }
    assert!(server.take_requests().is_empty());
    assert!(
        server.take_datagram().is_some(),
        "closing 기간에는 늦게 온 패킷에 종료 프레임으로 답해야 합니다"
    );
}
