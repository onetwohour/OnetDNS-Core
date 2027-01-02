use super::*;

use std::collections::BTreeSet;

use crate::conn::limits::ACK_DELAY_MS;
use crate::conn::queue::StreamRange;
use crate::conn::recovery::ack_ranges;
use crate::conn::testing::{
    client_after_longest_retry, client_cfg, established_doq_pair, keyed_server, packet_kinds, pump,
    sent_frames, server_cfg,
};
use crate::doq::stream_bytes;
use crate::frame;
use crate::params::TransportParams;
use crate::sizes::{
    MAX_ACK_FRAME, MAX_LONG_HEADER_OVERHEAD, MAX_RECV_UDP_PAYLOAD, MAX_RETRY_TOKEN,
};

#[test]
fn client_hello_longer_than_a_packet_goes_out_at_once() {
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"ORIGDCID",
        b"CLNTSCID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    let flight: Vec<Vec<u8>> = std::iter::from_fn(|| client.take_datagram()).collect();
    assert!(flight.len() >= 2, "데이터그램 {}개", flight.len());
    assert!(flight
        .iter()
        .all(|dg| (MIN_INITIAL_DATAGRAM..=MAX_DATAGRAM).contains(&dg.len())));
    assert!(client.spaces[INITIAL].out_crypto.is_empty());
}

#[test]
fn a_crypto_frame_fills_the_room_left_and_no_more() {
    let offset = 1 << 14;
    for used in 0..=FRAMES_END {
        let mut space = SpaceState::default();
        space.out_crypto = vec![0; FRAMES_END];
        space.send_crypto_offset = offset;
        let mut buf = vec![0; used];
        let mut ack_eliciting = false;
        append_crypto_chunk(&mut space, &mut buf, &mut ack_eliciting, FRAMES_END);
        let taken = FRAMES_END - space.out_crypto.len();
        assert!(
            buf.len() <= FRAMES_END,
            "{used}바이트 뒤의 CRYPTO 프레임이 넘쳤습니다"
        );
        let mut one_more = Vec::new();
        let data = vec![0; taken + 1];
        frame::encode(&mut one_more, &Frame::Crypto { offset, data });
        assert!(
            used + one_more.len() > FRAMES_END,
            "{used}바이트 뒤에 {taken}바이트만 실었습니다"
        );
    }
}

#[test]
fn datagrams_carrying_initial_packets_are_padded_to_the_minimum() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();

    let mut checked = 0usize;
    for _ in 0..8 {
        let mut moved = false;
        while let Some(dg) = client.take_datagram() {
            if carries_initial(&dg) {
                assert!(
                    dg.len() >= MIN_INITIAL_DATAGRAM,
                    "클라이언트가 Initial 을 {}바이트 데이터그램으로 보냈습니다",
                    dg.len()
                );
                checked += 1;
            }
            server.recv_copy(&dg).expect("server recv");
            moved = true;
        }
        while let Some(dg) = server.take_datagram() {
            if carries_initial(&dg) {
                assert!(
                    dg.len() >= MIN_INITIAL_DATAGRAM,
                    "서버가 Initial 을 {}바이트 데이터그램으로 보냈습니다",
                    dg.len()
                );
                checked += 1;
            }
            client.recv_copy(&dg).expect("client recv");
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
fn a_server_initial_that_only_acknowledges_is_not_padded() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    let first = client.take_datagram().expect("첫 데이터그램");
    assert!(
        client.take_datagram().is_some(),
        "hello 가 데이터그램 하나에 들어가 재려던 것을 재지 못했습니다"
    );
    server.recv_copy(&first).unwrap();
    let ack = server.take_datagram().expect("ACK 데이터그램");
    assert_eq!(packet_kinds(&ack), ["Initial"]);
    assert!(
        ack.len() < MIN_INITIAL_DATAGRAM,
        "ACK 만 담은 Initial 을 {}바이트로 채웠습니다",
        ack.len()
    );
    assert!(server.take_datagram().is_none());
}

#[test]
fn a_server_answers_with_initial_and_handshake_packets_in_one_datagram() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    let flight: Vec<_> = std::iter::from_fn(|| server.take_datagram())
        .map(|dg| packet_kinds(&dg))
        .collect();
    assert!(flight.contains(&vec!["Initial", "Handshake"]), "{flight:?}");
}

#[test]
fn initial_datagram_is_padded_when_one_rtt_data_is_ready() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    client.send_dns_message(0, b"\x00\x00 QUERY").unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).unwrap();
    }
    let answer: Vec<Vec<u8>> = std::iter::from_fn(|| client.take_datagram()).collect();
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
        server.recv_copy(dg).unwrap();
    }
    assert!(server.is_handshake_complete());
}

#[test]
fn an_ack_repeats_what_earlier_acks_covered() {
    let mut conn = keyed_server();
    let mut ping = Vec::new();
    frame::encode(&mut ping, &Frame::Ping);
    let mut acked = None;
    for pn in 1..=4 {
        conn.process_packet(APP, pn, &ping).unwrap();
        let datagram = conn.take_datagram().expect("ACK 를 보내지 않았습니다");
        acked = sent_frames(&conn, &datagram)
            .into_iter()
            .find_map(|frame| match frame {
                Frame::Ack {
                    largest,
                    first_range,
                    ranges,
                    ..
                } => ack_ranges(largest, first_range, &ranges).map(Iterator::collect::<Vec<_>>),
                _ => None,
            });
    }
    assert_eq!(
        acked,
        Some(vec![(1, 4)]),
        "앞서 보낸 ACK 가 덮은 패킷을 다시 확인하지 않았습니다"
    );
}

#[test]
fn the_longest_ack_fits_beside_the_longest_token() {
    let mut space = SpaceState::default();
    let first = 1 << 40;
    for pn in (first..first + u64::from(u128::BITS)).step_by(2) {
        assert!(space.accept_packet_number(pn, 0));
    }
    let ack = space.ack(0).unwrap();
    let Frame::Ack { ranges, .. } = &ack else {
        panic!("ACK frame expected");
    };
    assert_eq!(ranges.len() as u32, u128::BITS / 2 - 1);
    assert_eq!(frame::encoded_len(&ack), MAX_ACK_FRAME);
    let longest_header = MAX_LONG_HEADER_OVERHEAD + 2 + MAX_RETRY_TOKEN;
    assert!(frame::encoded_len(&ack) + longest_header <= MAX_DATAGRAM);
}

#[test]
fn large_stream_is_packetized_within_datagram_limit() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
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
        while let Some(datagram) = client.take_datagram() {
            assert!(
                datagram.len() <= MAX_DATAGRAM,
                "모든 UDP 데이터그램이 로컬 상한 이하"
            );
            total_datagrams += 1;
            server.recv_copy(&datagram).unwrap();
            moved = true;
        }
        while let Some(datagram) = server.take_datagram() {
            client.recv_copy(&datagram).unwrap();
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
fn coalesced_datagrams_stay_within_the_unprobed_path_limit() {
    // The RFC 9000 value, not MAX_DATAGRAM, or the test would loosen along with it.
    let unprobed_path_limit = 1200;
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).unwrap();
    }
    let advertised = client
        .peer_transport_params()
        .map(|tp| tp.max_udp_payload_size);
    assert!(
        advertised.is_some_and(|limit| limit > unprobed_path_limit as u64),
        "상대가 1200바이트보다 큰 크기를 알리지 않아 재려던 것을 재지 못했습니다: {advertised:?}"
    );
    while client.take_datagram().is_some() {}

    client.spaces[HANDSHAKE]
        .out_crypto
        .extend_from_slice(&[0; 250]);
    client.send_stream(0, &[0x5a; 900], true).unwrap();
    let sizes: Vec<usize> = std::iter::from_fn(|| client.take_datagram())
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
fn initial_with_the_longest_retry_token_fits_the_datagram_limit() {
    let (mut client, token) = client_after_longest_retry();
    client.spaces[INITIAL]
        .out_crypto
        .extend_from_slice(&[0; 2 * MAX_DATAGRAM]);
    let datagrams: Vec<Vec<u8>> = std::iter::from_fn(|| client.take_datagram()).collect();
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
fn a_ping_is_acknowledged() {
    let (mut client, mut server) = established_doq_pair();
    assert_eq!(client.bytes_in_flight(), 0);
    client.set_now(1_000);
    client.ping();
    let ping = client.take_datagram().expect("PING 을 실은 패킷");
    assert!(
        client.bytes_in_flight() > 0,
        "PING 이 ACK 를 요구하지 않았습니다"
    );
    server.recv_copy(&ping).unwrap();
    let ack = server
        .take_datagram()
        .expect("서버가 PING 에 ACK 하지 않았습니다");
    client.set_now(1_040);
    client.recv_copy(&ack).unwrap();
    assert_eq!(client.bytes_in_flight(), 0);
    assert_eq!(client.last_activity_ms(), 1_040);
}

fn query_arriving_at(now: u64) -> (Connection, Connection) {
    let (mut client, mut server) = established_doq_pair();
    client.set_now(now);
    client.send_dns_message(0, b"\x00\x00 QUERY").unwrap();
    let query = client.due_datagram().expect("질의 패킷");
    server.set_now(now);
    server.recv_copy(&query).unwrap();
    assert_eq!(server.take_stream_requests().len(), 1);
    (client, server)
}

#[test]
fn an_answer_takes_the_ack_of_its_query_along() {
    let (mut client, mut server) = query_arriving_at(1_000);
    assert_eq!(server.due_datagram(), None, "답보다 먼저 ACK 만 보냈습니다");
    let answered = 1_000 + ACK_DELAY_MS - 1;
    server.set_now(answered);
    server.send_dns_message(0, b"\x00\x00 ANSWER").unwrap();
    let answer = server.due_datagram().expect("답 패킷");
    assert_eq!(server.due_datagram(), None);
    let before = client.srtt_ms();
    client.set_now(answered);
    client.recv_copy(&answer).unwrap();
    assert_eq!(client.bytes_in_flight(), 0, "답에 ACK 가 없습니다");
    assert_eq!(
        client.srtt_ms(),
        before,
        "ACK 가 기다린 시간을 왕복 시간으로 셌습니다"
    );
    server.set_now(answered + ACK_DELAY_MS);
    assert_eq!(server.due_datagram(), None, "ACK 를 두 번 보냈습니다");
}

#[test]
fn an_ack_that_nothing_takes_along_leaves_by_itself() {
    let (mut client, mut server) = query_arriving_at(1_000);
    let due = 1_000 + ACK_DELAY_MS;
    assert_eq!(server.next_timeout_ms(), Some(due));
    server.set_now(due - 1);
    assert_eq!(server.due_datagram(), None);
    server.on_timeout(due);
    let ack = server.due_datagram().expect("기한이 된 ACK");
    client.set_now(due);
    client.recv_copy(&ack).unwrap();
    assert_eq!(client.bytes_in_flight(), 0);
    assert!(server.next_timeout_ms().is_none_or(|at| at > due));
}

#[test]
fn a_second_packet_and_one_after_a_gap_are_acknowledged_at_once() {
    let ping = |client: &mut Connection| {
        client.ping();
        client.due_datagram().expect("PING 을 실은 패킷")
    };
    let (mut client, mut server) = query_arriving_at(1_000);
    server.recv_copy(&ping(&mut client)).unwrap();
    assert!(server.due_datagram().is_some(), "두 번째 패킷");

    server.recv_copy(&ping(&mut client)).unwrap();
    assert_eq!(server.due_datagram(), None);
    server.hurry_ack();
    assert!(server.due_datagram().is_some());

    let late = ping(&mut client);
    server.recv_copy(&ping(&mut client)).unwrap();
    assert!(server.due_datagram().is_some(), "하나를 건너뛴 패킷");
    server.recv_copy(&late).unwrap();
    assert!(server.due_datagram().is_some(), "늦게 온 패킷");
}

#[test]
fn resent_data_is_cut_to_the_room_left() {
    let mut streams = SendStreams::default();
    streams.add(0, vec![7; 2000], true);
    for queued in [
        OutFrame::from(Frame::Crypto {
            offset: 0,
            data: vec![9; 2000],
        }),
        OutFrame::from(StreamRange {
            id: 0,
            offset: 0,
            len: 2000,
            fin: true,
        }),
    ] {
        let mut queue = FrameQueue::default();
        queue.push(queued.clone());
        let mut buf = vec![0; FRAMES_END - 700];
        let mut kept = SentPackets::default();
        let mut ack_eliciting = false;
        append_queued_frames(
            &mut queue,
            &mut buf,
            &mut kept,
            &mut ack_eliciting,
            FRAMES_END,
            &streams,
        );
        assert_eq!(
            buf.len(),
            FRAMES_END,
            "{queued:?} 로 남은 자리를 채우지 않았습니다"
        );
        let rest = queue.pop_front();
        let kept: Vec<OutFrame> = kept.building().cloned().collect();
        let (sent, rest) = match (kept.as_slice(), rest) {
            (
                [OutFrame::Frame(Frame::Crypto { offset: 0, data })],
                Some(OutFrame::Frame(Frame::Crypto { offset, data: rest })),
            ) => {
                assert_eq!(offset, data.len() as u64);
                (data.len(), rest.len())
            }
            ([OutFrame::Stream(sent)], Some(OutFrame::Stream(rest))) => {
                assert!(!sent.fin && rest.fin && rest.offset == sent.len as u64);
                (sent.len, rest.len)
            }
            (kept, rest) => panic!("{queued:?} 를 잘못 잘랐습니다: {kept:?}, {rest:?}"),
        };
        assert!(sent > 0 && sent + rest == 2000 && queue.is_empty());
    }

    let append = |queue: &mut FrameQueue, buf: &mut Vec<u8>| {
        append_queued_frames(
            queue,
            buf,
            &mut SentPackets::default(),
            &mut false,
            FRAMES_END,
            &streams,
        );
    };
    let data = StreamRange {
        id: 0,
        offset: 0,
        len: 2000,
        fin: true,
    };
    let no_data = FRAMES_END - frame::stream_fields(data.id, data.offset) - 1;
    let mut queue = FrameQueue::default();
    queue.push(data);
    let mut buf = vec![0; no_data];
    append(&mut queue, &mut buf);
    assert!(
        buf.len() == no_data && queue.len() == 1,
        "데이터 없는 STREAM 프레임을 썼습니다"
    );

    let fin_only = StreamRange {
        id: 0,
        offset: 2000,
        len: 0,
        fin: true,
    };
    let fields = frame::stream_fields(fin_only.id, fin_only.offset);
    let mut queue = FrameQueue::default();
    queue.push(fin_only);
    let mut buf = vec![0; FRAMES_END - fields];
    append(&mut queue, &mut buf);
    assert_eq!(
        queue.len(),
        1,
        "길이 필드가 들어갈 자리 없이 FIN 을 썼습니다"
    );
    buf.truncate(FRAMES_END - fields - 1);
    append(&mut queue, &mut buf);
    assert!(
        queue.is_empty() && buf.len() == FRAMES_END,
        "들어갈 자리가 있는 FIN 을 쓰지 않았습니다"
    );
}

#[test]
fn a_fin_alone_waits_for_room_for_its_frame() {
    let mut conn = keyed_server();
    conn.send_streams.add(0, Vec::new(), true);
    let fields = frame::stream_fields(0, 0);
    let mut buf = vec![0; FRAMES_END - fields];
    conn.append_stream_frames(&mut buf, &mut false, FRAMES_END);
    let kept = |conn: &Connection| conn.spaces.app.sent.building().count();
    assert!(
        buf.len() == FRAMES_END - fields && kept(&conn) == 0,
        "길이 필드가 들어갈 자리 없이 FIN 을 썼습니다"
    );
    buf.truncate(FRAMES_END - fields - 1);
    conn.append_stream_frames(&mut buf, &mut false, FRAMES_END);
    assert!(
        buf.len() == FRAMES_END && kept(&conn) == 1,
        "들어갈 자리가 있는 FIN 을 쓰지 않았습니다"
    );
}

#[test]
fn nothing_follows_a_short_header_packet() {
    let mut conn = keyed_server();
    let mut buf = Vec::new();
    let mut dg = Datagram {
        buf: &mut buf,
        padded: false,
        ended: false,
    };
    conn.ping();
    assert!(conn.build_short_packet(&mut dg));
    conn.ping();
    assert!(
        !conn.build_short_packet(&mut dg),
        "1-RTT 패킷 뒤에 패킷을 붙였습니다"
    );
}

#[test]
fn no_packet_goes_ahead_of_one_that_did_not_fit() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(datagram) = client.take_datagram() {
        server.recv_copy(&datagram).unwrap();
    }
    let filled = MAX_DATAGRAM - TAG_LEN - server.long_header(ptype::HANDSHAKE).len(PN_LEN);
    let datagram = |buf| Datagram {
        buf,
        padded: false,
        ended: false,
    };
    let mut buf = vec![0; filled];
    let mut dg = datagram(&mut buf);
    assert!(!server.build_long_packet(HANDSHAKE, &mut dg));
    server.ping();
    assert!(
        !server.build_short_packet(&mut dg),
        "들어가지 못한 Handshake 패킷보다 1-RTT 패킷을 먼저 실었습니다"
    );

    let mut control = vec![0; filled];
    assert!(
        server.build_short_packet(&mut datagram(&mut control)),
        "대조군이 무효입니다. 1-RTT 패킷이 남은 자리에 들어가지 않습니다"
    );
    let mut empty = Vec::new();
    assert!(
        server.build_long_packet(HANDSHAKE, &mut datagram(&mut empty)),
        "대조군이 무효입니다. 보낼 Handshake 패킷이 없습니다"
    );
}

#[test]
fn a_flush_that_sends_nothing_allocates_nothing() {
    let (mut client, mut server) = established_doq_pair();
    let mut sent = None;
    let held = onetdns_core::test_alloc::peak(|| sent = server.take_datagram());
    assert!(
        sent.is_none() && held == 0,
        "할 일 없는 flush 가 {held}바이트를 잡았습니다"
    );

    client.send_dns_message(0, b"\x00\x00 QUERY").unwrap();
    client.bytes_in_flight = client.cwnd;
    let held = onetdns_core::test_alloc::peak(|| sent = client.take_datagram());
    assert!(
        sent.is_none() && held == 0,
        "창이 닫힌 flush 가 {held}바이트를 잡았습니다"
    );
}

#[test]
fn answer_datagrams_are_full_but_the_last() {
    let (client, mut server) = established_doq_pair();
    let mut client = crate::doq_client::DoqClient::new(client);
    client.send_query(b"\x00\x00 QUERY").unwrap();
    let mut sizes = Vec::new();
    let mut answered = false;
    for _ in 0..100 {
        while let Some(dg) = client.conn_mut().take_datagram() {
            server.recv_copy(&dg).unwrap();
        }
        for (id, _) in server.take_stream_requests() {
            server.send_dns_message(id, &[0x5a; 16_000]).unwrap();
        }
        while let Some(dg) = server.take_datagram() {
            assert_eq!(
                dg.capacity(),
                MAX_DATAGRAM,
                "데이터그램 버퍼를 한 번에 잡지 않았습니다"
            );
            sizes.push(dg.len());
            client.conn_mut().recv_copy(&dg).unwrap();
        }
        answered |= !client.take_responses().is_empty();
        if answered {
            break;
        }
    }
    assert!(
        answered && sizes.len() > 2,
        "답이 오지 않았습니다: {sizes:?}"
    );
    assert!(
        sizes[..sizes.len() - 1]
            .iter()
            .all(|&size| size == MAX_DATAGRAM),
        "덜 채운 데이터그램을 보냈습니다: {sizes:?}"
    );
}

const DNS_BLOCK: u16 = 468;

const DATA_BLOCK: usize = stream_bytes(DNS_BLOCK);

fn lengths_and_padding(answers: &[u16], data_block: usize) -> Vec<(usize, usize)> {
    let mut server = keyed_server();
    server.take_peer_limits(&TransportParams::server_defaults());
    server.pad_stream_data(data_block);
    for (stream, &len) in (0..).step_by(4).zip(answers) {
        let query = b"\x00\x01q".to_vec();
        server.on_stream(stream, 0, true, query).unwrap();
        server.next_stream_request().expect("질의");
        let answer = vec![0x5a; len.into()];
        server.send_dns_message(stream, &answer).unwrap();
    }
    let mut sent = Vec::new();
    while let Some(dg) = server.take_datagram() {
        let frames = sent_frames(&server, &dg);
        let padding = frames.iter().map(|frame| match frame {
            Frame::Padding(len) => *len,
            _ => 0,
        });
        sent.push((dg.len(), padding.sum()));
    }
    sent
}

fn lengths_for(answers: &[u16]) -> Vec<usize> {
    let sent = lengths_and_padding(answers, DATA_BLOCK);
    sent.into_iter().map(|(len, _)| len).collect()
}

#[test]
fn padded_datagrams_have_a_length_per_block_of_data() {
    let one_block = lengths_for(&[1])[0];
    let two_blocks = one_block + DATA_BLOCK;
    for first in [1, 2, 61, 62, DNS_BLOCK - 1, DNS_BLOCK] {
        assert_eq!(lengths_for(&[first]), [one_block], "답 {first}바이트");
        let second = first + DATA_BLOCK as u16;
        assert_eq!(lengths_for(&[second]), [two_blocks], "답 {second}바이트");
    }
    let fills_a_datagram =
        (MAX_DATAGRAM - (one_block - DATA_BLOCK)) as u16 - stream_bytes(0) as u16;
    let lengths: BTreeSet<usize> = (1..=2 * MAX_DATAGRAM as u16)
        .step_by(17)
        .chain(fills_a_datagram..=fills_a_datagram + 64)
        .flat_map(|answer| lengths_for(&[answer]))
        .collect();
    assert_eq!(lengths_for(&[fills_a_datagram]), [MAX_DATAGRAM]);
    assert_eq!(lengths_for(&[fills_a_datagram + 1]).len(), 2);
    let offset_field = varint::len(MAX_DATAGRAM as u64);
    let all = [
        one_block,
        one_block + offset_field,
        two_blocks,
        two_blocks + offset_field,
        MAX_DATAGRAM,
    ];
    assert_eq!(lengths, BTreeSet::from(all));
}

#[test]
fn answers_in_one_datagram_share_its_blocks() {
    let shared = lengths_for(&[100, 100, 100]);
    assert_eq!(shared.len(), 1);
    for others in [[1, 1, 1], [1, 1, 298], [20, 400, 44]] {
        assert_eq!(lengths_for(&others), shared, "답 {others:?}");
    }
    assert_eq!(lengths_for(&[200, 200, 200]), [shared[0] + DATA_BLOCK]);
}

#[test]
fn answers_of_whole_blocks_get_no_padding() {
    for answers in [&[DNS_BLOCK][..], &[DNS_BLOCK, DNS_BLOCK]] {
        let padding: Vec<usize> = (lengths_and_padding(answers, DATA_BLOCK).into_iter())
            .map(|(_, padding)| padding)
            .collect();
        assert_eq!(padding, [0], "답 {answers:?}");
    }
    let unpadded = lengths_and_padding(&[1], 0);
    assert!(
        matches!(unpadded[..], [(len, 0)] if len < DATA_BLOCK),
        "패딩을 정하지 않은 연결이 {unpadded:?} 를 보냈습니다"
    );
}

#[test]
fn a_resent_answer_is_padded_again_and_an_ack_is_not() {
    let (mut client, mut server) = established_doq_pair();
    server.pad_stream_data(DATA_BLOCK);
    client.send_dns_message(0, b"\x00\x00 QUERY").unwrap();
    server.recv_copy(&client.take_datagram().unwrap()).unwrap();
    assert_eq!(server.take_stream_requests().len(), 1);
    let ack = server.take_datagram().expect("ACK");
    assert!(
        matches!(sent_frames(&server, &ack)[..], [Frame::Ack { .. }]),
        "ACK 에 패딩을 붙였습니다"
    );
    client.recv_copy(&ack).unwrap();

    server.set_now(1_000);
    server.send_dns_message(0, b"\x00\x00 ANSWER").unwrap();
    let answer = server.take_datagram().expect("답");
    assert!(answer.len() > DATA_BLOCK);
    server.on_timeout(1_000 + server.base_pto_ms());
    let resent = server.take_datagram().expect("다시 보낸 답");
    assert_eq!(resent.len(), answer.len());
    client.recv_copy(&resent).unwrap();
    assert_eq!(
        client.take_stream_requests(),
        [(0, b"\x00\x00 ANSWER".to_vec())]
    );
}

#[test]
fn a_closed_connection_queues_no_ping() {
    let (mut client, _server) = established_doq_pair();
    client.close(0, "done");
    client.ping();
    assert!(
        client.out_frames_app.is_empty(),
        "닫힌 연결에 PING 을 넣었습니다"
    );
}
