use onetdns_core::test_alloc;

use super::*;
use crate::conn::queue::StreamRange;
use crate::conn::recovery::is_retransmittable;
use crate::conn::testing::{
    client_cfg, established_doq_pair, forge_packet, install_application_keys, pump, server_cfg,
};
use crate::conn::APP;
use crate::doq::{DoqClient, DoqResponse, MAX_STREAM_BYTES};
use crate::frame;
use crate::h3::{H3Client, MAX_H3_STREAM_BUFFER};
use crate::params::TransportParams;

/// A server that builds 1-RTT packets without a handshake.
fn keyed_server() -> Connection {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    install_application_keys(&mut conn, &[7; 32]);
    conn.remote_cid = b"CLIENTID".to_vec();
    conn
}

/// The ranges of the stream's data the packets awaiting acknowledgment carry, in order.
fn sent_ranges(conn: &Connection, stream: u64) -> Vec<StreamRange> {
    conn.spaces[APP]
        .sent
        .iter()
        .flat_map(|packet| &packet.frames)
        .filter_map(|frame| match frame {
            OutFrame::Stream(range) if range.id == stream => Some(*range),
            _ => None,
        })
        .collect()
}

/// The stream's data the packets awaiting acknowledgment carry, in order.
fn sent_stream_data(conn: &Connection, stream: u64) -> Vec<u8> {
    sent_ranges(conn, stream)
        .iter()
        .flat_map(|range| conn.send_streams.resend(range).unwrap())
        .copied()
        .collect()
}

fn sent_frames(conn: &Connection) -> Vec<&OutFrame> {
    conn.spaces[APP]
        .sent
        .iter()
        .flat_map(|packet| &packet.frames)
        .collect()
}

#[test]
/// What a stream the peer opens keeps while its request comes in, added to what it keeps while its
/// answer goes out, is at least [`Connection::PEER_STREAM_BYTES`].
fn a_peer_stream_keeps_at_least_its_stream_bytes() {
    let mut conn = keyed_server();
    let before = conn.retained_payload_bytes();
    // Each map ends full, so no slack hides an overcount. The requests answered come and go before
    // the requests that stay, as an entry removed among others can leave a map grown.
    let streams = 56;
    for id in (streams..2 * streams).map(|number| number << 2) {
        conn.on_stream(id, 0, true, b"\x00\x01q".to_vec()).unwrap();
        assert_eq!(conn.take_stream_requests().len(), 1);
        conn.send_stream(id, &[], true).unwrap();
    }
    for number in 0..streams {
        conn.on_stream(number << 2, 0, false, b"\x00".to_vec())
            .unwrap();
    }
    let kept = conn.retained_payload_bytes() - before;
    assert!(
        kept >= streams as usize * Connection::PEER_STREAM_BYTES,
        "스트림 하나가 쥐는 양을 실제보다 많게 셌습니다: 스트림 {streams}개가 {kept} 바이트"
    );
}

/// The largest DNS message as a DoQ stream carries it.
fn largest_doq_message() -> Vec<u8> {
    let mut message = vec![0x5a; MAX_STREAM_BYTES];
    message[..2].copy_from_slice(&u16::MAX.to_be_bytes());
    message
}

#[test]
/// A DoQ message keeps no more room than its length gives, however the peer cuts it: whole but
/// for its last byte, or its end before its start.
fn doq_messages_keep_no_more_than_their_length() {
    let message = largest_doq_message();
    let (whole, last) = (message.len(), message.len() - 1);
    for pieces in [[(0, last), (last, whole)], [(1000, whole), (0, 1000)]] {
        let mut conn = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );
        for (start, end) in pieces {
            let piece = message[start..end].to_vec();
            conn.on_stream(0, start as u64, end == whole, piece)
                .unwrap();
        }
        let taken = conn.take_stream_requests();
        assert_eq!(
            taken.len(),
            1,
            "{pieces:?}로 자른 메시지가 끝나지 않았습니다"
        );
        let query = &taken[0].1;
        assert_eq!(query[..], message[2..]);
        assert!(
            query.capacity() <= MAX_STREAM_BYTES,
            "{pieces:?}로 자른 메시지가 {} 바이트를 쥡니다",
            query.capacity()
        );
    }
}

/// A client with the client defaults and its server, past the handshake.
fn established_with_client_defaults() -> (Connection, Connection) {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::client_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    (client, server)
}

#[test]
/// A DoQ client takes answers whole, so it keeps room for a whole answer to each query it waits
/// on, also after answers that each sent part of themselves filled the window it had.
fn a_doq_client_keeps_room_for_every_answer() {
    let mut client = DoqClient::new(established_with_client_defaults().0);
    let asked: Vec<u64> = (0..3)
        .map(|_| client.send_query(b"\x00\x00 query").unwrap())
        .collect();

    let answer = largest_doq_message();
    let cut = 43_000;
    for &id in &asked {
        let part = answer[..cut].to_vec();
        client.conn_mut().on_stream(id, 0, false, part).unwrap();
    }
    assert!(client.take_responses().is_empty());
    for &id in &asked {
        let rest = answer[cut..].to_vec();
        client
            .conn_mut()
            .on_stream(id, cut as u64, true, rest)
            .expect("창이 기다리는 답을 모두 담지 못합니다");
    }
    let answers = client.take_responses();
    assert_eq!(answers.len(), asked.len());
    for (_, response) in answers {
        assert_eq!(response, DoqResponse::Dns(answer[2..].to_vec()));
    }
}

#[test]
/// What an upstream may send a DoQ client that it has not taken is a whole answer for each query in
/// flight and no more, from the first query on.
fn a_doq_client_lets_in_no_more_than_an_answer_per_query() {
    let mut client = DoqClient::new(established_with_client_defaults().0);
    let id = client.send_query(b"\x00\x00 query").unwrap();
    // Without its first byte, so none of it can be taken.
    let answer = largest_doq_message();
    let rest = answer[1..].to_vec();
    client.conn_mut().on_stream(id, 1, false, rest).unwrap();
    assert_eq!(
        client
            .conn_mut()
            .on_stream(id, MAX_STREAM_BYTES as u64, false, vec![0]),
        Err(QuicError::FlowControl)
    );
}

#[test]
/// An HTTP/3 client takes responses as they arrive, yet keeps room for a whole response to each
/// request in flight, both as it sends requests and as it takes data. As with the room for
/// streams, the limit rises once the peer has used half of it, so the peer always has half.
fn an_h3_client_keeps_room_for_every_response() {
    fn assert_room(client: &H3Client, requests: u64) {
        let conn = client.conn();
        let room = conn.local_max_data - conn.recv_total_highest;
        assert!(
            room >= requests * MAX_H3_STREAM_BUFFER as u64 / 2,
            "요청 {requests}개를 기다리는데 창이 {room} 바이트입니다"
        );
    }
    let (conn, mut server) = established_with_client_defaults();
    let mut client = H3Client::new(conn);
    let asked: Vec<u64> = (1..=3)
        .map(|requests| {
            let id = client
                .send_request("dns.example", "/dns-query", b"\x00\x00 query")
                .unwrap();
            assert_room(&client, requests);
            id
        })
        .collect();
    while let Some(dg) = client.next_datagram() {
        server.recv_datagram(&dg).unwrap();
    }
    for &id in &asked {
        client
            .conn_mut()
            .on_stream(id, 0, false, vec![0; 80_000])
            .unwrap();
    }
    // The server's acknowledgment of the requests makes the client take the data.
    while let Some(dg) = server.next_datagram() {
        client.recv_datagram(&dg).unwrap();
    }
    assert_room(&client, 3);
}

#[test]
/// The peer may have `open` streams that are not done at once, none with no room. The limit goes
/// up only once the peer has used half of what it may have, never goes down, and stops at what
/// RFC 9000 allows.
fn peer_stream_credit_follows_the_room_it_is_given() {
    // (opened, done, limit, open, limit after)
    let cases = [
        (0, 0, 10, 20, 20),
        (0, 0, 10, 19, 10),
        (6, 2, 10, 12, 14),
        (6, 2, 10, 8, 10),
        (6, 6, 10, 4, 10),
        (10, 10, 10, 1, 11),
        (10, 10, 10, 0, 10),
        (10, 9, 10, 1, 10),
        (3, 3, 10, 0, 10),
        (0, 0, 10, u64::MAX, MAX_STREAMS_LIMIT),
    ];
    for (opened, done, limit, open, after) in cases {
        let mut conn = keyed_server();
        conn.peer_opened_bidi = opened;
        conn.peer_retired_bidi = done;
        conn.local_max_streams_bidi = limit;
        conn.allow_peer_streams(open);
        let queued: Vec<_> = conn
            .out_limits
            .iter()
            .filter(|frame| matches!(frame, OutFrame::Frame(Frame::MaxStreams { .. })))
            .cloned()
            .collect();
        let raised = (after > limit).then_some(Frame::MaxStreams {
            uni: false,
            max: after,
        });
        assert_eq!(
            (conn.local_max_streams_bidi, queued),
            (after, raised.into_iter().map(OutFrame::from).collect()),
            "{opened}개를 열고 {done}개를 마친 상대의 한도 {limit}에서 한 번에 {open}개를 허락한 \
             결과가 틀렸습니다"
        );
    }

    let mut closed = keyed_server();
    let limit = closed.local_max_streams_bidi;
    closed.close(0, "");
    closed.allow_peer_streams(limit);
    assert_eq!(
        closed.local_max_streams_bidi, limit,
        "닫힌 연결이 스트림을 더 허락했습니다"
    );
}

#[test]
/// Answers a peer never acknowledges are all taken, and they and the packets that carry them count
/// in what the connection holds, so the listener's memory lease bounds them.
fn unacknowledged_answers_are_taken_and_counted() {
    let (mut client, _server) = established_doq_pair();
    client.cwnd = 1 << 40;
    client.burst_credit = u64::MAX;
    client.peer_max_streams_bidi = 1 << 40;
    client.peer_max_data = MAX_FLOW_CONTROL;
    let before = client.retained_payload_bytes();
    let answers = 4096u64;
    for id in (0..answers).map(|n| n << 2) {
        client.send_stream(id, &[0x5a; 30], true).unwrap();
        while client.next_datagram().is_some() {}
    }

    assert!(!client.send_streams.has_unsent());
    assert!(!client.is_closed());
    let grown = client.retained_payload_bytes() - before;
    let carried = answers as usize * (size_of::<OutFrame>() + 30);
    assert!(
        grown >= carried,
        "확인받지 못한 답 {answers}개 가운데 {grown} 바이트만 셌다"
    );
}

#[test]
fn local_stream_and_flow_limits_are_non_destructive_backpressure() {
    let mut conn = keyed_server();
    let mut peer_tp = TransportParams::server_defaults();
    peer_tp.initial_max_stream_data_bidi_remote = 1024;
    conn.peer_tp = Some(peer_tp);

    assert_eq!(conn.open_uni_stream(), Ok(3));
    assert_eq!(conn.send_stream(1, b"response", true), Ok(()));
    conn.flush();
    assert_eq!(conn.send_streams.len(), 1);
    assert!(sent_stream_data(&conn, 1).is_empty());
    assert!(!conn.is_closed());

    conn.peer_max_streams_uni = 1;
    assert_eq!(conn.open_uni_stream(), Ok(7));

    let mut credit = Vec::new();
    frame::encode(&mut credit, &Frame::MaxStreams { uni: false, max: 1 });
    frame::encode(&mut credit, &Frame::MaxData(1024));
    conn.process_packet(APP, 1, &credit).unwrap();
    conn.flush();
    assert!(!conn.send_streams.has_unsent());
    assert_eq!(sent_stream_data(&conn, 1), b"response");
    assert!(!conn.is_closed());
}

#[test]
/// Connection credit that comes in small steps goes to one stream's data until it is whole, then
/// to the next's: an answer is of use only whole.
fn credit_in_small_steps_finishes_one_answer_before_the_next() {
    let mut conn = keyed_server();
    conn.peer_max_streams_bidi = 2;
    conn.send_streams.raise_limit(1, 16);
    conn.send_streams.raise_limit(5, 16);
    conn.peer_max_data = 4;

    conn.send_stream(1, b"abcdef", true).unwrap();
    conn.send_stream(5, b"uvwxyz", true).unwrap();
    conn.flush();
    assert_eq!(conn.send_total, 4);
    assert_eq!(sent_stream_data(&conn, 1), b"abcd");
    assert!(sent_stream_data(&conn, 5).is_empty());

    conn.peer_max_data = 8;
    conn.flush();
    assert_eq!(conn.send_total, 8);
    assert_eq!(sent_stream_data(&conn, 1), b"abcdef");
    assert_eq!(sent_stream_data(&conn, 5), b"uv");

    conn.peer_max_data = 12;
    conn.flush();
    assert!(!conn.send_streams.has_unsent());
    assert_eq!(conn.send_total, 12);
    assert_eq!(sent_stream_data(&conn, 1), b"abcdef");
    assert_eq!(sent_stream_data(&conn, 5), b"uvwxyz");
}

#[test]
/// Streams waiting on their limits are out of turn, so building a packet does not look at them, and
/// a raised limit brings back only its own stream.
fn waiting_streams_cost_nothing_until_their_limit_rises() {
    let mut conn = keyed_server();
    conn.peer_max_streams_bidi = 1 << 20;
    conn.peer_max_data = MAX_FLOW_CONTROL;
    for number in 0..1000 {
        conn.send_stream((number << 2) | 1, b"answer", true)
            .unwrap();
    }
    conn.flush();
    assert_eq!(conn.send_streams.len(), 1000);
    assert_eq!(
        conn.send_streams.first_turn().map(|next| next.id),
        None,
        "한도를 기다리는 스트림은 차례에 없다"
    );

    conn.on_max_stream_data(17, 6).unwrap();
    assert_eq!(conn.send_streams.first_turn().map(|next| next.id), Some(17));
    conn.flush();
    assert_eq!(sent_stream_data(&conn, 17), b"answer");
    let waiting = (0..1000)
        .filter(|number| {
            conn.send_streams
                .get((number << 2) | 1)
                .is_some_and(SendStream::has_unsent)
        })
        .count();
    assert_eq!(waiting, 999);
}

#[test]
/// While nothing can go out, a limit the peer raises a byte at a time cuts no frames; the data is
/// framed once packets can carry it.
fn credit_raised_a_byte_at_a_time_cuts_frames_only_as_packets_go_out() {
    let mut conn = keyed_server();
    conn.peer_max_streams_bidi = 1;
    conn.peer_max_data = MAX_FLOW_CONTROL;
    conn.send_stream(1, &[0x5a; 1 << 16], true).unwrap();
    conn.bytes_in_flight = conn.cwnd;
    for max in 1..=500 {
        conn.on_max_stream_data(1, max).unwrap();
        conn.flush();
    }
    assert!(conn.out_frames_app.is_empty());
    assert!(sent_frames(&conn).is_empty());
    assert_eq!(
        conn.send_streams
            .first_turn()
            .map(|next| (next.id, next.offset)),
        Some((1, 0))
    );

    conn.bytes_in_flight = 0;
    conn.flush();
    let frames = sent_frames(&conn);
    assert_eq!(frames.len(), 1, "한 프레임에 담긴다: {frames:?}");
    assert_eq!(sent_stream_data(&conn, 1), [0x5a; 500]);
}

#[test]
/// RFC 9000 makes the final size the bytes sent, which the peer counts against flow control; the
/// bytes still queued are not in it.
fn stop_sending_resets_at_the_framed_size_and_drops_the_rest() {
    let mut conn = keyed_server();
    conn.peer_max_streams_bidi = 1;
    conn.send_streams.raise_limit(1, 16);
    conn.peer_max_data = 3;

    conn.send_stream(1, b"abcdef", true).unwrap();
    conn.flush();
    assert_eq!(conn.send_total, 3);

    assert_eq!(sent_stream_data(&conn, 1), b"abc");

    conn.on_stop_sending(1, 0x42).unwrap();
    conn.peer_max_data = 16;
    conn.flush();
    assert!(!conn.send_streams.has_unsent());
    assert_eq!(
        sent_ranges(&conn, 1)
            .iter()
            .map(|range| range.len)
            .sum::<usize>(),
        3,
        "멈춘 스트림의 남은 데이터는 보내지 않는다"
    );
    assert_eq!(conn.send_total, 3);
    assert!(sent_frames(&conn).contains(
        &&Frame::ResetStream {
            id: 1,
            error_code: 0x42,
            final_size: 3
        }
        .into()
    ));
}

#[test]
/// A send of nothing but a FIN holds entries without data, and so does a limit the peer raised;
/// what they hold counts in what the connection holds too.
fn empty_sends_are_counted() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"h3".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let before = conn.retained_payload_bytes();
    let sends = 4096u64;
    let kept = test_alloc::kept(|| {
        for id in (0..sends).map(|n| (n << 2) | 1) {
            conn.send_stream(id, &[], true).unwrap();
            conn.on_max_stream_data(id, 1 << 20).unwrap();
        }
    });

    assert_eq!(conn.send_streams.len(), sends as usize);
    assert_eq!(
        conn.send_streams.peer_max(1),
        1 << 20,
        "대조군이 무효입니다. 올린 한도가 남지 않았습니다"
    );
    let grown = conn.retained_payload_bytes() - before;
    assert!(
        kept <= grown,
        "빈 송신 {sends}개가 {kept} 바이트를 쥐었는데 {grown} 바이트만 셌다"
    );
}

#[test]
fn loopback_doq_query_response() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());

    let dns_query = b"\xAB\xCD QUERY-DNS-MESSAGE-BYTES";
    client.send_dns_message(0, dns_query).unwrap();
    while let Some(dg) = client.next_datagram() {
        server.recv_datagram(&dg).unwrap();
    }

    let reqs = server.take_stream_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].0, 0);
    assert_eq!(reqs[0].1, dns_query);

    let dns_resp = b"\xAB\xCD RESPONSE-DNS-MESSAGE";
    server.send_dns_message(0, dns_resp).unwrap();
    while let Some(dg) = server.next_datagram() {
        client.recv_datagram(&dg).unwrap();
    }
    let resps = client.take_stream_requests();
    assert_eq!(resps.len(), 1);
    assert_eq!(resps[0].0, 0);
    assert_eq!(resps[0].1, dns_resp);
}

#[test]
/// The flow control credit a finished request frees goes in the packet that acknowledges the
/// request. With room for one stream at a time, the stream it held goes back with the response.
fn request_credit_is_never_sent_alone() {
    // One request uses half of it, so taking each one raises the limit.
    let window = 2 * (2 + b"query".len() as u64);
    let mut server_tp = TransportParams::server_defaults();
    server_tp.initial_max_streams_bidi = 1;
    server_tp.initial_max_data = window;
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        server_tp,
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    let sent = |server: &Connection, wanted: fn(&OutFrame) -> bool| {
        sent_frames(server).into_iter().any(wanted)
    };

    client.send_dns_message(0, b"query").unwrap();
    while let Some(datagram) = client.next_datagram() {
        server.recv_datagram(&datagram).unwrap();
    }
    assert_eq!(server.take_stream_requests(), vec![(0, b"query".to_vec())]);
    server.allow_peer_streams(1);
    server.allow_peer_data(window);
    let acknowledgment: Vec<_> = std::iter::from_fn(|| server.next_datagram()).collect();
    assert_eq!(
        acknowledgment.len(),
        1,
        "확인과 흐름 제어 갱신은 한 패킷이어야 한다"
    );
    assert!(
        sent(&server, |frame| matches!(
            frame,
            OutFrame::Frame(Frame::MaxData(_))
        )),
        "흐름 제어 갱신을 보내지 않았다"
    );
    assert!(
        !sent(&server, |frame| matches!(
            frame,
            OutFrame::Frame(Frame::MaxStreams { .. })
        )),
        "답하기 전에 스트림을 돌려주었다"
    );
    server.send_dns_message(0, b"response").unwrap();
    server.allow_peer_streams(1);
    server.allow_peer_data(window);
    let response: Vec<_> = std::iter::from_fn(|| server.next_datagram()).collect();
    assert_eq!(response.len(), 1);
    assert!(
        sent(&server, |frame| matches!(
            frame,
            OutFrame::Frame(Frame::MaxStreams { uni: false, .. })
        )),
        "응답과 함께 스트림을 돌려주지 않았다"
    );
    for datagram in acknowledgment.iter().chain(&response) {
        client.recv_datagram(datagram).unwrap();
    }
    pump(&mut client, &mut server);

    client.send_dns_message(4, b"query").unwrap();
    while let Some(datagram) = client.next_datagram() {
        server.recv_datagram(&datagram).unwrap();
    }
    assert_eq!(server.take_stream_requests(), vec![(4, b"query".to_vec())]);
    server.send_dns_message(4, b"response").unwrap();
    server.allow_peer_streams(1);
    server.allow_peer_data(window);
    assert_eq!(
        std::iter::from_fn(|| server.next_datagram()).count(),
        1,
        "확인, 흐름 제어 갱신, 작은 응답은 한 패킷이어야 한다"
    );
}

#[test]
/// Two requests need more than the first window, so the second one goes through only on the
/// credit the first one freed.
fn completed_stream_replenishes_stream_and_connection_credit() {
    let mut server_tp = TransportParams::server_defaults();
    server_tp.initial_max_streams_bidi = 1;
    server_tp.initial_max_data = 32;
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        server_tp,
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);

    for (stream_id, query) in [(0, b"first-query-contents"), (4, b"second-query-content")] {
        client.send_dns_message(stream_id, query).unwrap();
        pump(&mut client, &mut server);
        let requests = server.take_stream_requests();
        assert_eq!(requests, vec![(stream_id, query.to_vec())]);
        server.send_dns_message(stream_id, b"response").unwrap();
        server.allow_peer_streams(1);
        server.allow_peer_data(32);
        pump(&mut client, &mut server);
        assert_eq!(
            client.take_stream_requests(),
            vec![(stream_id, b"response".to_vec())]
        );
    }

    assert_eq!(server.local_max_streams_bidi, 3);
    assert!(server.local_max_data > 32);
    assert_eq!(server.recv_buffered, 0);
}

#[test]
/// With room for one stream at a time, the peer gets one back only once its requests are answered
/// or reset: a request waiting for its answer still holds its stream.
fn a_stream_returns_to_the_peer_only_with_its_answer() {
    let mut server_tp = TransportParams::server_defaults();
    server_tp.initial_max_streams_bidi = 1;
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        server_tp,
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);

    client.send_dns_message(0, b"first").unwrap();
    pump(&mut client, &mut server);
    assert_eq!(server.take_stream_requests(), vec![(0, b"first".to_vec())]);
    client.send_dns_message(4, b"second").unwrap();
    server.allow_peer_streams(1);
    pump(&mut client, &mut server);
    assert!(
        server.take_stream_requests().is_empty(),
        "답하기 전에 다음 스트림을 열게 했습니다"
    );

    server.send_dns_message(0, b"answer").unwrap();
    server.allow_peer_streams(1);
    pump(&mut client, &mut server);
    assert_eq!(server.take_stream_requests(), vec![(4, b"second".to_vec())]);
    client.send_dns_message(8, b"third").unwrap();
    server.allow_peer_streams(1);
    pump(&mut client, &mut server);
    assert!(server.take_stream_requests().is_empty());

    server
        .reset_stream(4, crate::doq::UNSPECIFIED_ERROR)
        .unwrap();
    server.allow_peer_streams(1);
    pump(&mut client, &mut server);
    assert_eq!(server.take_stream_requests(), vec![(8, b"third".to_vec())]);
    assert_eq!(
        server.reset_stream(4, crate::doq::UNSPECIFIED_ERROR),
        Err(QuicError::StreamClosed)
    );
}

#[test]
/// The stream is done with the answer; STOP_SENDING arriving after it does not count it again.
fn stop_sending_after_the_answer_returns_no_second_stream() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    conn.on_stream(0, 0, true, b"\x00\x05query".to_vec())
        .unwrap();
    assert_eq!(conn.take_stream_requests(), vec![(0, b"query".to_vec())]);
    assert_eq!(conn.peer_retired_bidi, 0);

    conn.send_dns_message(0, b"answer").unwrap();
    assert_eq!(conn.peer_retired_bidi, 1);
    conn.on_stop_sending(0, 0x3).unwrap();
    assert_eq!(conn.peer_retired_bidi, 1);
}

#[test]
/// RESET_STREAM may be the first frame of a stream. The server answers it with its own reset,
/// which the client must take as a frame for a stream it opened.
fn a_stream_opened_by_its_reset_takes_the_peers_reset() {
    let (mut client, mut server) = established_doq_pair();
    client.reset_stream(0, 0x3).unwrap();
    pump(&mut client, &mut server);
    assert_eq!(server.take_resets(), vec![(0, 0x3)]);
    assert_eq!(client.take_resets(), vec![(0, 0x3)]);
    assert!(!client.is_closed() && !server.is_closed());
}

#[test]
/// RFC 9250 makes a DoQ message whose length prefix disagrees with its stream a connection error.
/// Skipping it instead would leave its stream unanswered, holding a place under the stream limit.
fn a_doq_length_that_disagrees_with_the_stream_closes_the_connection() {
    for message in [
        &b"\x00"[..],
        b"\x00\x00",
        b"\x00\x05four",
        b"\x00\x05sixsix",
    ] {
        let (mut client, mut server) = established_doq_pair();
        client.send_stream(0, message, true).unwrap();
        pump(&mut client, &mut server);
        assert!(server.take_stream_requests().is_empty());
        assert!(server.is_closed());
        pump(&mut client, &mut server);
        assert_eq!(
            client.peer_close().map(|close| close.error_code),
            Some(crate::doq::PROTOCOL_ERROR),
            "{message:?}"
        );
    }
}

#[test]
/// A server's connection limit stays where it is when the caller takes data, since the caller
/// still holds it, and slides only when the caller allows the window again.
fn application_reads_release_buffer_and_slide_flow_control_windows() {
    let mut tp = TransportParams::server_defaults();
    tp.initial_max_data = 4;
    tp.initial_max_stream_data_bidi_remote = 2;
    let mut conn =
        Connection::new_server(server_cfg(vec![b"h3".to_vec()]), b"SERVERID".to_vec(), tp);
    conn.read_streams_as_they_arrive();

    conn.on_stream(0, 0, false, b"ab".to_vec()).unwrap();
    assert_eq!(conn.recv_buffered, 2);

    assert_eq!(conn.take_readable(), vec![(0, b"ab".to_vec(), false)]);
    assert_eq!(conn.recv_buffered, 0);
    assert_eq!(conn.streams[&0].app_consumed, 2);
    assert_eq!(
        conn.local_max_data, 4,
        "서버가 꺼낸 데이터만큼 연결 한도를 올렸습니다"
    );
    assert_eq!(conn.local_stream_max[&0], MAX_STREAM_REASSEMBLY + 2);
    conn.allow_peer_data(4);
    assert_eq!(conn.local_max_data, 6);

    conn.on_stream(0, 2, false, b"cdef".to_vec()).unwrap();
    assert_eq!(conn.take_readable(), vec![(0, b"cdef".to_vec(), false)]);
    assert_eq!(conn.recv_buffered, 0);
    assert_eq!(conn.streams[&0].app_consumed, 6);
    conn.allow_peer_data(4);
    assert_eq!(conn.local_max_data, 10);
}

#[test]
/// Returning credit twice would inflate the window.
fn reset_after_application_read_releases_only_unconsumed_credit() {
    let mut tp = TransportParams::server_defaults();
    tp.initial_max_data = 4;
    tp.initial_max_stream_data_bidi_remote = 2;
    let mut conn =
        Connection::new_server(server_cfg(vec![b"h3".to_vec()]), b"SERVERID".to_vec(), tp);
    conn.read_streams_as_they_arrive();

    conn.on_stream(0, 0, false, b"ab".to_vec()).unwrap();
    conn.take_readable();
    conn.allow_peer_data(4);
    assert_eq!(conn.local_max_data, 6);

    conn.on_reset_stream(0, 0x10, 5).unwrap();
    conn.allow_peer_data(4);
    assert_eq!(conn.local_max_data, 9);
    assert_eq!(conn.recv_buffered, 0);
    assert!(!conn.local_stream_max.contains_key(&0));
    assert_eq!(conn.take_resets(), vec![(0, 0x10)]);
}

#[test]
/// A client holds nothing for later once it takes an answer, so its limit rises as it takes data,
/// keeping its first window, once the peer has used half of what it may send.
fn a_client_keeps_its_first_window_as_it_takes_data() {
    let mut tp = TransportParams::client_defaults();
    tp.initial_max_data = 8;
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        tp,
    )
    .unwrap();
    let raised = |conn: &Connection| -> Vec<u64> {
        conn.out_limits
            .iter()
            .filter_map(|frame| match frame {
                OutFrame::Frame(Frame::MaxData(max)) => Some(*max),
                _ => None,
            })
            .collect()
    };
    for id in [0, 4] {
        client.send_dns_message(id, b"query").unwrap();
    }

    client.on_stream(0, 0, true, b"\x00\x01a".to_vec()).unwrap();
    assert_eq!(client.take_stream_requests(), vec![(0, b"a".to_vec())]);
    assert!(
        raised(&client).is_empty(),
        "상대가 창의 절반을 쓰기 전에 한도를 올렸습니다"
    );

    client
        .on_stream(4, 0, true, b"\x00\x02ab".to_vec())
        .unwrap();
    assert!(raised(&client).is_empty(), "꺼내기 전에 한도를 올렸습니다");
    assert_eq!(client.take_stream_requests(), vec![(4, b"ab".to_vec())]);
    assert_eq!(raised(&client), vec![7 + 8]);
}

#[test]
fn one_byte_initial_stream_window_progresses_large_doq_message() {
    let mut server_tp = TransportParams::server_defaults();
    server_tp.initial_max_stream_data_bidi_remote = 1;
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        server_tp,
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);

    let query = vec![0x5a; 4096];
    client.send_dns_message(0, &query).unwrap();
    pump(&mut client, &mut server);

    assert_eq!(server.take_stream_requests(), vec![(0, query)]);
    assert!(!client.is_closed());
    assert!(!server.is_closed());
}

#[test]
/// Nor is its credit freed twice. The request is half the window, so credit freed twice would
/// raise the limit again.
fn retransmitted_stream_after_application_release_is_not_delivered_twice() {
    let request = b"\x00\x03dns";
    let window = 2 * request.len() as u64;
    let mut tp = TransportParams::server_defaults();
    tp.initial_max_data = window;
    let mut conn =
        Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID".to_vec(), tp);
    let mut payload = Vec::new();
    frame::encode(
        &mut payload,
        &Frame::Stream {
            id: 0,
            offset: 0,
            fin: true,
            data: request.to_vec(),
        },
    );

    conn.process_packet(APP, 1, &payload).unwrap();
    assert_eq!(conn.take_stream_requests(), vec![(0, b"dns".to_vec())]);
    conn.allow_peer_data(window);
    let max_data_after_release = conn.local_max_data;
    assert!(max_data_after_release > window);

    conn.process_packet(APP, 2, &payload).unwrap();
    assert!(conn.take_stream_requests().is_empty());
    conn.allow_peer_data(window);
    assert_eq!(conn.local_max_data, max_data_after_release);
}

/// What `recv_payload` counts, found by walking it.
fn walked_recv_payload(conn: &Connection) -> usize {
    let streams: usize = conn.streams.values().map(StreamRecv::held).sum();
    let events: usize = conn
        .readable
        .iter()
        .map(|(_, data, _)| data.capacity())
        .sum();
    streams + events
}

#[test]
/// However pieces of streams arrive, repeat, end, reset and are taken, the running count matches
/// what the streams and events hold, the data waits in one place only, and each stream comes out
/// at most once, whole.
fn stream_data_is_held_once_and_counted_as_held() {
    const LENGTH: usize = 18;
    let message = |stream: u64| {
        let mut message = vec![0x00, 0x10];
        message.resize(LENGTH, stream.to_le_bytes()[0]);
        message
    };
    for whole in [true, false] {
        let mut conn = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );
        if !whole {
            conn.read_streams_as_they_arrive();
        }
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % u64::try_from(bound).unwrap()).unwrap()
        };
        let mut arrived: HashMap<u64, Vec<u8>> = HashMap::new();
        let mut delivered = std::collections::HashSet::new();
        for step in 0..3000 {
            let stream = u64::try_from(step / 25 + random(8)).unwrap();
            let id = stream << 2;
            match random(40) {
                0 => conn.on_reset_stream(id, 0x10, LENGTH as u64).unwrap(),
                1..=4 if whole => {
                    for (id, query) in conn.take_stream_requests() {
                        assert!(delivered.insert(id), "{id} 스트림이 두 번 나왔습니다");
                        assert_eq!(query, message(id >> 2)[2..]);
                    }
                }
                1..=4 => {
                    for (id, data, end) in conn.take_readable() {
                        let so_far = arrived.entry(id).or_default();
                        so_far.extend(data);
                        if end {
                            assert!(delivered.insert(id), "{id} 스트림이 두 번 끝났습니다");
                            assert_eq!(*so_far, message(id >> 2));
                        }
                    }
                }
                _ => {
                    let offset = random(LENGTH);
                    let end = offset + 1 + random(LENGTH - offset);
                    let piece = message(stream)[offset..end].to_vec();
                    conn.on_stream(id, offset as u64, end == LENGTH, piece)
                        .unwrap();
                }
            }
            conn.take_resets();
            assert_eq!(conn.recv_payload, walked_recv_payload(&conn));
            if whole {
                assert!(conn.readable.is_empty());
            } else {
                assert!(conn.completed_streams.is_empty());
                assert!(conn
                    .streams
                    .values()
                    .all(|stream| stream.buf.capacity() == 0));
            }
        }
        assert!(delivered.len() > 32, "{}개만 나왔습니다", delivered.len());
    }
}

#[test]
/// A stream reset after all its data arrived, but before it was taken, is not handed on, and
/// takes nothing with it.
fn a_stream_reset_before_it_is_taken_is_not_handed_on() {
    for whole in [true, false] {
        let mut conn = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );
        if !whole {
            conn.read_streams_as_they_arrive();
        }
        for id in [0, 4] {
            conn.on_stream(id, 0, true, b"\x00\x03dns".to_vec())
                .unwrap();
        }
        conn.on_reset_stream(0, 0x10, 5).unwrap();

        if whole {
            assert_eq!(conn.take_stream_requests(), vec![(4, b"dns".to_vec())]);
        } else {
            assert_eq!(
                conn.take_readable(),
                vec![(4, b"\x00\x03dns".to_vec(), true)]
            );
        }
        assert_eq!(conn.recv_payload, 0);
        assert_eq!(conn.take_resets(), vec![(0, 0x10)]);
    }
}

#[test]
/// A request reset before its end never gets an answer, so this side resets its part too, once,
/// and the stream is done, once, whether or not STOP_SENDING follows.
fn reset_stream_releases_credit_once_and_reports_cancellation() {
    // The reset stream is half of it, so credit released twice would raise the limit again.
    let final_size = 12;
    let initial_data = 2 * final_size;
    let mut tp = TransportParams::server_defaults();
    tp.initial_max_data = initial_data;
    let mut conn =
        Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID".to_vec(), tp);
    let resets_sent = |conn: &Connection| {
        conn.out_frames_app
            .iter()
            .filter(|frame| {
                matches!(
                    frame,
                    OutFrame::Frame(Frame::ResetStream {
                        id: 0,
                        error_code: 0x10,
                        ..
                    })
                )
            })
            .count()
    };

    conn.on_stream(0, 0, false, b"partial".to_vec()).unwrap();
    conn.on_reset_stream(0, 0x10, final_size).unwrap();
    conn.allow_peer_data(initial_data);

    assert_eq!(conn.take_resets(), vec![(0, 0x10)]);
    assert_eq!(conn.recv_buffered, 0);
    assert_eq!(conn.local_max_data, initial_data + final_size);
    assert_eq!(conn.peer_retired_bidi, 1);
    assert_eq!(resets_sent(&conn), 1);

    conn.on_reset_stream(0, 0x10, final_size).unwrap();
    conn.on_stop_sending(0, 0x10).unwrap();
    conn.allow_peer_data(initial_data);
    assert!(conn.take_resets().is_empty());
    assert_eq!(conn.local_max_data, initial_data + final_size);
    assert_eq!(conn.peer_retired_bidi, 1);
    assert_eq!(resets_sent(&conn), 1);
    assert!(conn.on_stream(0, 0, true, b"duplicate".to_vec()).is_ok());
    assert!(conn.take_stream_requests().is_empty());
}

#[test]
/// A STREAM frame waiting to be resent when STOP_SENDING arrives is dropped when the packet is
/// built.
fn stop_sending_drops_stream_frames_waiting_to_be_resent() {
    let (mut client, mut server) = established_doq_pair();
    client.send_dns_message(0, b"query").unwrap();
    while let Some(datagram) = client.next_datagram() {
        server.recv_datagram(&datagram).unwrap();
    }
    server.take_stream_requests();
    server.send_stream(0, b"queued", false).unwrap();
    while server.next_datagram().is_some() {}
    let space = &mut server.spaces[APP];
    let mut lost = Vec::new();
    space
        .sent
        .remove_lost(u64::MAX, |_| true, |packet| lost.extend(packet.frames));
    space.rtx.extend(lost);
    assert!(space
        .rtx
        .iter()
        .any(|frame| matches!(frame, OutFrame::Stream(range) if range.id == 0)));
    server.bytes_in_flight = 0;

    let mut payload = Vec::new();
    frame::encode(
        &mut payload,
        &Frame::StopSending {
            id: 0,
            error_code: 0x20,
        },
    );
    server
        .recv_datagram(&forge_packet(&mut client, APP, &payload))
        .unwrap();
    while server.next_datagram().is_some() {}

    assert!(sent_ranges(&server, 0).is_empty());
    assert!(sent_frames(&server).contains(
        &&Frame::ResetStream {
            id: 0,
            error_code: 0x20,
            final_size: 6
        }
        .into()
    ));
    assert!(server.spaces[APP].rtx.is_empty());
}

#[test]
fn stop_sending_before_response_prevents_late_stream_send() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"h3".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    conn.on_stream(0, 0, false, b"request".to_vec()).unwrap();
    conn.on_stop_sending(0, 0x21).unwrap();
    assert!(conn.out_frames_app.iter().any(|frame| matches!(
        frame,
        OutFrame::Frame(Frame::ResetStream {
            id: 0,
            error_code: 0x21,
            final_size: 0
        })
    )));

    conn.peer_max_data = 1024;
    assert_eq!(
        conn.send_stream(0, b"late response", true),
        Err(QuicError::StreamClosed)
    );
    assert!(!conn.send_streams.has_unsent());
    assert!(!conn.is_closed());
}

#[test]
/// A fully received stream has nothing to refuse, and RFC 9000 says not to send STOP_SENDING on
/// a stream that got RESET_STREAM.
fn stop_sending_skips_streams_that_already_ended() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"h3".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    conn.read_streams_as_they_arrive();
    conn.on_stream(0, 0, true, b"request".to_vec()).unwrap();
    conn.take_readable();
    conn.on_stream(4, 0, false, b"partial".to_vec()).unwrap();
    conn.on_reset_stream(4, 0x010c, 7).unwrap();
    conn.on_stream(8, 0, false, b"partial".to_vec()).unwrap();
    for id in [0, 4, 8] {
        conn.stop_sending(id, 0x010c);
    }
    let stopped: Vec<u64> = conn
        .out_frames_app
        .iter()
        .filter_map(|frame| match frame {
            OutFrame::Frame(Frame::StopSending { id, .. }) => Some(*id),
            _ => None,
        })
        .collect();
    assert_eq!(stopped, [8]);
}

#[test]
/// Data on a stream past the limit waits for MAX_STREAMS, but STOP_SENDING would go out at once
/// and name a stream the peer has not allowed.
fn stop_sending_skips_our_streams_past_the_peer_limit() {
    let (mut client, _server) = established_doq_pair();
    client.peer_max_streams_bidi = 1;
    for id in [0, 4] {
        client.send_stream(id, b"query", true).unwrap();
        client.stop_sending(id, 0x3);
    }
    let stopped: Vec<u64> = client
        .out_frames_app
        .iter()
        .filter_map(|frame| match frame {
            OutFrame::Frame(Frame::StopSending { id, .. }) => Some(*id),
            _ => None,
        })
        .collect();
    assert_eq!(stopped, [0]);
}

#[test]
/// A request given up before it went out never goes. Under the peer's stream limit its sending part
/// is reset at once. Past it nothing may name the stream yet, but the peer opens it on seeing a
/// later one, so it is reset and stopped once the limit covers it.
fn an_abandoned_request_never_goes_out() {
    let mut conn = keyed_server();
    conn.peer_max_streams_bidi = 1;
    conn.peer_max_data = MAX_FLOW_CONTROL;
    for id in [1, 5, 9] {
        conn.send_stream(id, b"query", true).unwrap();
        conn.abandon(id, 0x3);
    }
    conn.flush();
    let ended = |conn: &Connection| -> Vec<(u64, &str)> {
        (sent_frames(conn).into_iter())
            .filter_map(|frame| match frame {
                OutFrame::Frame(Frame::ResetStream {
                    id, final_size: 0, ..
                }) => Some((*id, "reset")),
                OutFrame::Frame(Frame::ResetStream { id, .. }) => Some((*id, "reset after data")),
                OutFrame::Frame(Frame::StopSending { id, .. }) => Some((*id, "stop")),
                _ => None,
            })
            .collect()
    };
    let raise = |conn: &mut Connection, max: u64| {
        let mut raised = Vec::new();
        frame::encode(&mut raised, &Frame::MaxStreams { uni: false, max });
        conn.process_packet(APP, max, &raised).unwrap();
        conn.flush();
    };
    assert_eq!(ended(&conn), [(1, "reset"), (1, "stop")]);
    raise(&mut conn, 2);
    assert_eq!(ended(&conn)[2..], [(5, "reset"), (5, "stop")]);
    raise(&mut conn, 3);
    assert_eq!(ended(&conn)[4..], [(9, "reset"), (9, "stop")]);
    for id in [1, 5, 9] {
        assert!(
            sent_ranges(&conn, id).is_empty(),
            "포기한 질의 {id}가 나갔습니다"
        );
    }
}

#[test]
/// A request given up before the handshake brings the peer's stream limit is ended once it does,
/// and the server never sees the query.
fn a_request_abandoned_before_the_limits_arrive_is_ended_with_them() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    client.send_dns_message(0, b"\x00\x00 QUERY").unwrap();
    client.abandon(0, 0x3);
    pump(&mut client, &mut server);
    assert!(client.is_handshake_confirmed());
    assert_eq!(server.take_stream_requests(), []);
    assert_eq!(server.take_resets(), [(0, 0x3)]);
}

#[test]
/// These frames can also open a peer's bidirectional stream. STOP_SENDING is answered with
/// RESET_STREAM.
fn send_side_frames_follow_stream_direction_and_limits() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"h3".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    assert_eq!(conn.on_stop_sending(0, 7), Ok(()));
    assert!(conn.out_frames_app.iter().any(|frame| matches!(
        frame,
        OutFrame::Frame(Frame::ResetStream {
            id: 0,
            error_code: 7,
            final_size: 0
        })
    )));
    assert_eq!(conn.on_max_stream_data(4, 2048), Ok(()));
    assert_eq!(conn.send_streams.peer_max(4), 2048);

    for id in [1, 2, 3] {
        assert_eq!(conn.on_stop_sending(id, 0), Err(QuicError::StreamState));
        assert_eq!(conn.on_max_stream_data(id, 10), Err(QuicError::StreamState));
    }
    let beyond = conn.local_max_streams_bidi << 2;
    assert_eq!(conn.on_stop_sending(beyond, 0), Err(QuicError::StreamLimit));
    assert_eq!(
        conn.on_max_stream_data(beyond, 10),
        Err(QuicError::StreamLimit)
    );
}

#[test]
/// Stream ID spaces are split by role.
fn peer_cannot_open_or_grant_credit_to_local_stream_ids() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"h3".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );

    assert_eq!(
        conn.on_stream(1, 0, false, b"forged".to_vec()),
        Err(QuicError::StreamState)
    );
    assert_eq!(conn.on_max_stream_data(1, 10), Err(QuicError::StreamState));
    assert_eq!(conn.on_max_stream_data(2, 10), Err(QuicError::StreamState));
    assert!(conn.streams.is_empty());
    assert_eq!(conn.send_streams.len(), 0);
}

#[test]
/// Once its FIN is sent a stream needs no more credit, so MAX_STREAM_DATA changes nothing, and once
/// the peer has the stream it does not bring its state back.
fn max_stream_data_after_send_fin_does_not_recreate_state() {
    let mut conn = keyed_server();
    conn.peer_max_data = 1024;
    conn.peer_max_streams_bidi = 1;
    conn.send_streams.raise_limit(1, 1024);
    conn.send_stream(1, b"done", true).unwrap();
    conn.flush();
    conn.on_max_stream_data(1, 2048).unwrap();
    assert_eq!(conn.send_streams.peer_max(1), 1024);

    let largest = conn.spaces[APP].next_pn - 1;
    conn.on_ack(APP, largest, 0, largest, &[]).unwrap();
    assert_eq!(conn.send_streams.len(), 0);
    conn.on_max_stream_data(1, 4096).unwrap();
    assert_eq!(conn.send_streams.len(), 0);
}

#[test]
/// A lost update would leave the peer blocked for good.
fn flow_control_updates_are_retransmittable() {
    assert!(is_retransmittable(&Frame::MaxData(10).into()));
    assert!(is_retransmittable(
        &Frame::MaxStreamData { id: 0, max: 10 }.into()
    ));
    assert!(is_retransmittable(
        &Frame::MaxStreams {
            uni: false,
            max: 10
        }
        .into()
    ));
    assert!(is_retransmittable(
        &Frame::ResetStream {
            id: 0,
            error_code: 0,
            final_size: 0
        }
        .into()
    ));
}

#[test]
/// With room for one stream at a time, a peer can keep opening and cancelling them, past those it
/// was first allowed. What the closed streams leave behind must not grow with the cycles.
fn reset_cycles_leave_no_per_stream_state() {
    let (mut client, mut server) = established_doq_pair();
    let cycles = 2 * TransportParams::server_defaults().initial_max_streams_bidi;
    for number in 0..cycles {
        let id = number << 2;
        client.send_stream(id, b"\x00\x40partial", false).unwrap();
        pump(&mut client, &mut server);
        client.reset_stream(id, 0x10).unwrap();
        client.stop_sending(id, 0x10);
        pump(&mut client, &mut server);
        assert_eq!(server.take_resets(), vec![(id, 0x10)]);
        assert_eq!(client.take_resets(), vec![(id, 0x10)]);
        server.allow_peer_streams(1);
        pump(&mut client, &mut server);
    }
    assert!(server.streams.is_empty(), "끊은 스트림의 상태가 남았습니다");
    assert!(server.local_stream_max.is_empty());
    assert_eq!(server.send_streams.len(), 0);
    assert_eq!(server.recv_buffered, 0);
    for ranges in [&server.closed_recv_ranges, &server.stopped_send_ranges] {
        assert_eq!(
            ranges.ranges(0),
            vec![(0, cycles - 1)],
            "닫힌 스트림 기록이 범위 하나로 합쳐지지 않았습니다"
        );
    }
}

#[test]
/// RFC 9000 holds the peer to the stream limit this side has sent. A raise still queued behind a
/// full window does not count yet; otherwise a peer that never acknowledges could open and close
/// streams without end, each leaving a frame queued.
fn peer_streams_are_held_to_the_limit_actually_sent() {
    let (mut client, mut server) = established_doq_pair();
    let limit = TransportParams::server_defaults().initial_max_streams_bidi;
    let churn = |client: &mut Connection,
                 server: &mut Connection,
                 numbers: std::ops::Range<u64>|
     -> Result<(), QuicError> {
        for number in numbers {
            let id = number << 2;
            let mut payload = Vec::new();
            frame::encode(&mut payload, &Frame::StopSending { id, error_code: 0 });
            frame::encode(
                &mut payload,
                &Frame::ResetStream {
                    id,
                    error_code: 0,
                    final_size: 0,
                },
            );
            server.recv_datagram(&forge_packet(client, APP, &payload))?;
            server.take_resets();
            server.allow_peer_streams(limit);
        }
        Ok(())
    };
    let max_streams_queued = |server: &Connection| {
        server
            .out_limits
            .iter()
            .filter(|frame| matches!(frame, OutFrame::Frame(Frame::MaxStreams { .. })))
            .count()
    };

    server.bytes_in_flight = server.cwnd;
    churn(&mut client, &mut server, 0..limit).unwrap();
    assert_eq!(
        max_streams_queued(&server),
        1,
        "새 스트림 한도는 가장 최근 것 하나만 기다려야 합니다"
    );

    server.bytes_in_flight = 0;
    server.flush();
    while server.next_datagram().is_some() {}
    assert_eq!(
        max_streams_queued(&server),
        0,
        "대조군이 무효입니다. 윈도우를 열었는데 새 스트림 한도를 보내지 않았습니다"
    );
    server.bytes_in_flight = server.cwnd;
    churn(&mut client, &mut server, limit..limit * 2)
        .expect("보낸 한도 안의 스트림을 거절했습니다");
    assert_eq!(
        churn(&mut client, &mut server, limit * 2..limit * 2 + 1),
        Err(QuicError::StreamLimit),
        "아직 보내지 않은 한도로 스트림을 열게 했습니다"
    );
}

#[test]
/// A client lets the server open no bidirectional stream, so one the server opens is a stream
/// limit error rather than data the client reads and drops.
fn a_client_lets_the_server_open_no_bidirectional_stream() {
    let client = |params| {
        Connection::new_client(
            client_cfg(vec![b"doq".to_vec()]),
            b"INITDCID".to_vec(),
            b"CLIENTID".to_vec(),
            params,
        )
        .unwrap()
    };
    let server_stream = 1;
    assert_eq!(
        client(TransportParams::server_defaults()).on_stream(server_stream, 0, false, vec![0]),
        Ok(()),
        "대조군이 무효입니다. 한도가 있어도 서버의 스트림을 받지 않았습니다"
    );
    assert_eq!(
        client(TransportParams::client_defaults()).on_stream(server_stream, 0, false, vec![0]),
        Err(QuicError::StreamLimit),
        "클라이언트가 서버의 양방향 스트림을 받았습니다"
    );
}
