use super::*;
use crate::conn::limits::MAX_RECV_UDP_PAYLOAD;
use crate::conn::recovery::ack_ranges;
use crate::conn::testing::{
    client_after_longest_retry, client_cfg, established_doq_pair, packet_kinds, pump, server_cfg,
};
use crate::frame;
use crate::params::TransportParams;

#[test]
fn client_hello_longer_than_a_packet_goes_out_at_once() {
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"ORIGDCID".to_vec(),
        b"CLNTSCID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    let flight: Vec<Vec<u8>> = std::iter::from_fn(|| client.next_datagram()).collect();
    assert!(flight.len() >= 2, "데이터그램 {}개", flight.len());
    assert!(flight
        .iter()
        .all(|dg| (MIN_INITIAL_DATAGRAM..=MAX_DATAGRAM).contains(&dg.len())));
    assert!(client.spaces[INITIAL].out_crypto.is_empty());
}

#[test]
/// A CRYPTO frame takes as much of the room left in the packet as fits with its fields, and never
/// more, whatever length the field holding its length takes.
fn a_crypto_frame_fills_the_room_left_and_no_more() {
    let offset = 1 << 14;
    for used in 0..=MAX_PACKET_PAYLOAD {
        let mut space = SpaceState {
            out_crypto: vec![0; CRYPTO_CHUNK],
            send_crypto_offset: offset,
            ..SpaceState::default()
        };
        let mut payload = vec![0; used];
        let mut ack_eliciting = false;
        append_crypto_chunk(
            &mut space,
            &mut payload,
            &mut Vec::new(),
            &mut ack_eliciting,
            MAX_PACKET_PAYLOAD,
        );
        let taken = CRYPTO_CHUNK - space.out_crypto.len();
        assert!(
            payload.len() <= MAX_PACKET_PAYLOAD,
            "{used}바이트 뒤의 CRYPTO 프레임이 넘쳤습니다"
        );
        let mut one_more = Vec::new();
        let data = vec![0; taken + 1];
        frame::encode(&mut one_more, &Frame::Crypto { offset, data });
        assert!(
            taken == CRYPTO_CHUNK || used + one_more.len() > MAX_PACKET_PAYLOAD,
            "{used}바이트 뒤에 {taken}바이트만 실었습니다"
        );
    }
}

#[test]
/// RFC 9000 requires datagrams carrying an Initial to be at least 1200 bytes, and a receiver
/// may drop smaller ones, stalling the handshake without an error. The rule applies to the
/// server's datagrams too.
fn datagrams_carrying_initial_packets_are_padded_to_the_minimum() {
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

    let mut checked = 0usize;
    for _ in 0..8 {
        let mut moved = false;
        while let Some(dg) = client.next_datagram() {
            if carries_initial(&dg) {
                assert!(
                    dg.len() >= MIN_INITIAL_DATAGRAM,
                    "클라이언트가 Initial 을 {}바이트 데이터그램으로 보냈습니다",
                    dg.len()
                );
                checked += 1;
            }
            server.recv_datagram(&dg).expect("server recv");
            moved = true;
        }
        while let Some(dg) = server.next_datagram() {
            if carries_initial(&dg) {
                assert!(
                    dg.len() >= MIN_INITIAL_DATAGRAM,
                    "서버가 Initial 을 {}바이트 데이터그램으로 보냈습니다",
                    dg.len()
                );
                checked += 1;
            }
            client.recv_datagram(&dg).expect("client recv");
            moved = true;
        }
        if !moved {
            break;
        }
    }
    assert!(
        checked >= 2,
        "양쪽의 Initial 을 보지 못해 이 테스트가 재려던 것을 측정하지 못했습니다"
    );
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}

fn carries_initial(dg: &[u8]) -> bool {
    !dg.is_empty() && dg[0] & 0x80 != 0 && (dg[0] & 0x30) == 0x00
}

#[test]
/// A 1-RTT packet reads to the datagram's end, so no padding can follow it; it must go
/// separately for the Initial datagram to be padded.
fn initial_datagram_is_padded_when_one_rtt_data_is_ready() {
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
    while let Some(dg) = client.next_datagram() {
        server.recv_datagram(&dg).unwrap();
    }
    while let Some(dg) = server.next_datagram() {
        client.recv_datagram(&dg).unwrap();
    }
    let answer: Vec<Vec<u8>> = std::iter::from_fn(|| client.next_datagram()).collect();
    let kinds: Vec<Vec<&str>> = answer.iter().map(|dg| packet_kinds(dg)).collect();
    assert!(
        kinds.iter().flatten().any(|kind| *kind == "Initial")
            && kinds.iter().flatten().any(|kind| *kind == "1-RTT"),
        "Initial 과 1-RTT 를 함께 보내지 않아 이 테스트가 재려던 것을 측정하지 못했습니다: {kinds:?}"
    );
    for (dg, kinds) in answer.iter().zip(&kinds) {
        if kinds.contains(&"Initial") {
            assert!(
                dg.len() >= MIN_INITIAL_DATAGRAM && !kinds.contains(&"1-RTT"),
                "Initial 을 담은 {}바이트 데이터그램: {kinds:?}",
                dg.len()
            );
        }
    }

    for dg in &answer {
        server.recv_datagram(dg).unwrap();
    }
    assert!(server.is_handshake_complete());
}

#[test]
fn ack_build_releases_received_packet_history() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut ping = Vec::new();
    frame::encode(&mut ping, &Frame::Ping);
    for pn in 1..=32 {
        conn.process_packet(APP, pn, &ping).unwrap();
    }

    assert_eq!(conn.spaces[APP].recv_pns.len(), 32);
    assert!(conn.build_ack(APP).is_some());
    assert!(conn.spaces[APP].recv_pns.is_empty());
}

#[test]
fn ack_build_encodes_disjoint_received_ranges() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    conn.spaces[APP].recv_pns = vec![1, 2, 5, 8, 9];

    let Frame::Ack {
        largest,
        first_range,
        ranges,
        ..
    } = conn.build_ack(APP).unwrap()
    else {
        panic!("ACK frame expected");
    };
    assert_eq!((largest, first_range), (9, 1));
    assert_eq!(ranges, vec![(1, 0), (1, 1)]);
    assert_eq!(
        ack_ranges(largest, first_range, &ranges),
        Some(vec![(8, 9), (5, 5), (1, 2)])
    );
}

#[test]
fn ack_build_caps_sparse_ranges_and_packet_size() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    conn.spaces[APP].recv_pns = (0..100u64).step_by(2).collect();
    let ack = conn.build_ack(APP).unwrap();
    let Frame::Ack { ranges, .. } = &ack else {
        panic!("ACK frame expected");
    };
    assert_eq!(ranges.len(), MAX_ACK_RANGES);
    let mut encoded = Vec::new();
    frame::encode(&mut encoded, &ack);
    assert!(encoded.len() <= MAX_PACKET_PAYLOAD);
}

#[test]
fn large_stream_is_packetized_within_datagram_limit() {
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

    let dns_query = vec![0x5a; 60_000];
    client.send_dns_message(0, &dns_query).unwrap();

    let mut total_datagrams = 0usize;
    for _ in 0..100 {
        let mut moved = false;
        while let Some(datagram) = client.next_datagram() {
            assert!(
                datagram.len() <= MAX_DATAGRAM,
                "모든 UDP 데이터그램이 로컬 상한 이하"
            );
            total_datagrams += 1;
            server.recv_datagram(&datagram).unwrap();
            moved = true;
        }
        while let Some(datagram) = server.next_datagram() {
            client.recv_datagram(&datagram).unwrap();
            moved = true;
        }
        if !moved {
            break;
        }
    }
    assert!(total_datagrams > 1, "큰 메시지는 여러 패킷으로 분할");
    let requests = server.take_stream_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].1, dns_query);
}

#[test]
/// This side does no path MTU discovery, so RFC 9000 keeps it at 1200 bytes; the peer's
/// max_udp_payload_size is what the peer can receive, not what the path carries. A Handshake
/// packet in a datagram the path drops would be resent at the same size on every PTO and never
/// arrive.
fn coalesced_datagrams_stay_within_the_unprobed_path_limit() {
    // Uses the RFC 9000 value instead of MAX_DATAGRAM; tied to that constant, the test would
    // loosen along with it and miss the regression.
    let unprobed_path_limit = 1200;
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
    while let Some(dg) = client.next_datagram() {
        server.recv_datagram(&dg).unwrap();
    }
    while let Some(dg) = server.next_datagram() {
        client.recv_datagram(&dg).unwrap();
    }
    let advertised = client.peer_tp.as_ref().map(|tp| tp.max_udp_payload_size);
    assert!(
        advertised.is_some_and(|limit| limit > unprobed_path_limit as u64),
        "상대가 1200바이트보다 큰 크기를 알리지 않아 재려던 것을 재지 못했습니다: {advertised:?}"
    );
    while client.next_datagram().is_some() {}

    client.spaces[HANDSHAKE]
        .out_crypto
        .extend_from_slice(&[0; 250]);
    client.send_stream(0, &[0x5a; 900], true).unwrap();
    client.flush();
    let sizes: Vec<usize> = std::iter::from_fn(|| client.next_datagram())
        .map(|dg| dg.len())
        .collect();
    let total: usize = sizes.iter().sum();
    assert!(
        total > unprobed_path_limit && total as u64 <= MAX_RECV_UDP_PAYLOAD,
        "두 패킷을 합친 크기가 두 한도 사이에 있지 않아 재려던 것을 재지 못했습니다: {sizes:?}"
    );
    assert!(
        sizes.iter().all(|&size| size <= unprobed_path_limit),
        "1200바이트보다 큰 데이터그램을 보냈습니다: {sizes:?}"
    );
}

#[test]
/// The token rides in every Initial packet, so the frame room must shrink by that much;
/// otherwise an Initial full of handshake data would exceed the limit.
fn initial_with_the_longest_retry_token_fits_the_datagram_limit() {
    let (mut client, token) = client_after_longest_retry();
    client.spaces[INITIAL]
        .out_crypto
        .extend_from_slice(&[0; 2 * MAX_DATAGRAM]);
    let mut datagrams = Vec::new();
    for _ in 0..8 {
        client.flush();
        datagrams.extend(std::iter::from_fn(|| client.next_datagram()));
    }
    assert!(
        datagrams.len() > 2,
        "Initial 이 여러 데이터그램으로 나뉘지 않아 재려던 것을 재지 못했습니다: {}",
        datagrams.len()
    );
    for datagram in &datagrams {
        let header = crate::retry::parse_initial_header(datagram).expect("Initial 파싱");
        assert_eq!(header.token, token.as_slice());
        assert!(
            datagram.len() <= MAX_DATAGRAM,
            "토큰을 실은 Initial 을 {}바이트 데이터그램으로 보냈습니다",
            datagram.len()
        );
    }
}

#[test]
/// With nothing else outstanding, a PING still draws an acknowledgment, which tells a live peer
/// from one that is gone. The acknowledgment restarts the idle timer.
fn a_ping_is_acknowledged() {
    let (mut client, mut server) = established_doq_pair();
    assert_eq!(client.bytes_in_flight(), 0);
    client.set_now(1_000);
    client.ping();
    let ping = client.next_datagram().expect("PING 을 실은 패킷");
    assert!(
        client.bytes_in_flight() > 0,
        "PING 이 ACK 를 요구하지 않았습니다"
    );
    server.recv_datagram(&ping).unwrap();
    let ack = server
        .next_datagram()
        .expect("서버가 PING 에 ACK 하지 않았습니다");
    client.set_now(1_040);
    client.recv_datagram(&ack).unwrap();
    assert_eq!(client.bytes_in_flight(), 0);
    assert_eq!(client.last_activity_ms(), 1_040);
}

#[test]
/// A closed connection never sends its queued frames; a PING queued there would only hold memory.
fn a_closed_connection_queues_no_ping() {
    let (mut client, _server) = established_doq_pair();
    client.close(0, "done");
    client.ping();
    assert!(
        client.out_frames_app.is_empty(),
        "닫힌 연결에 PING 을 넣었습니다"
    );
}
