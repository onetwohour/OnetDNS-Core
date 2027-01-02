use super::*;
use crate::conn::queue::StreamRange;
use crate::conn::testing::{
    client_cfg, datagrams, deliver, deliver_query, doq_client, doq_server, encode_frames,
    established_doq_pair, forge_packet, keyed_server, pump, sent_frames, sent_packets, server_cfg,
    stopped_at_the_limit, StoppedAtTheLimit,
};
use crate::frame;
use crate::params::{TransportParams, DEFAULT_MAX_ACK_DELAY_MS};

#[test]
fn packets_carrying_an_answer_keep_at_least_their_sent_bytes() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);
    server.cwnd = 1 << 40;
    server.burst_credit = 1 << 40;
    let answer = vec![0; usize::from(u16::MAX)];
    server.send_dns_message(0, &answer).unwrap();
    while server.take_datagram().is_some() {}
    assert!(
        !server.send_streams.has_unsent(),
        "답을 한꺼번에 보내지 못했습니다"
    );
    let kept = server.spaces.app.sent.retained_bytes();
    let least = Connection::sent_packets_bytes(answer.len() + 2);
    assert!(
        kept >= least,
        "답을 실은 패킷이 쥐는 양을 실제보다 많게 셌습니다: {kept} 바이트를 {least} 바이트로"
    );
}

#[test]
fn each_timeout_leaves_a_later_deadline() {
    let new_client = || {
        Connection::new_client(
            client_cfg(vec![b"doq".to_vec()]),
            b"INITDCID",
            b"CLIENTID",
            TransportParams::server_defaults(),
        )
        .unwrap()
    };
    let mut waiting = new_client();
    waiting.flush();
    let mut answering = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = new_client();
    while let Some(dg) = client.take_datagram() {
        answering.recv_copy(&dg).unwrap();
    }
    answering.flush();
    let (mut asking, mut idle) = established_doq_pair();
    asking.send_dns_message(0, b"\x00\x00 QUERY").unwrap();
    asking.flush();
    idle.set_now(1);
    let (_, mut closing) = established_doq_pair();
    closing.close(0x2, "bye");
    let cases = [
        ("첫 패킷에 답을 받지 못한 클라이언트", waiting),
        ("답을 확인받지 못한 핸드셰이크의 서버", answering),
        ("질의를 확인받지 못한 연결", asking),
        ("쉬는 연결", idle),
        ("닫힌 연결", closing),
    ];
    for (name, mut conn) in cases {
        let mut now = 0;
        while let Some(due) = conn.next_timeout_ms() {
            assert!(
                due > now,
                "{name}: {now} ms 에 돌린 타이머가 그대로 남았습니다"
            );
            now = due;
            conn.on_timeout(now);
            conn.flush();
        }
        assert!(conn.is_terminated(), "{name}: 끝나지 않았습니다");
    }
}

#[test]
fn huge_ack_range_stays_compact_and_malformed_ranges_are_rejected() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let largest = 1u64 << 60;
    conn.spaces.app.next_pn = largest + 1;

    assert_eq!(conn.on_ack(APP, largest, 0, largest, &[]), Ok(()));
    assert_eq!(
        ack_ranges(largest, largest, &[]).map(Iterator::collect::<Vec<_>>),
        Some(vec![(0, largest)])
    );
    assert_eq!(
        conn.on_ack(APP, 0, 0, 1, &[]),
        Err(QuicError::FrameEncoding)
    );
    assert_eq!(
        conn.on_ack(APP, 10, 0, 0, &[(9, 0)]),
        Err(QuicError::FrameEncoding)
    );
}

#[test]
fn ack_cannot_claim_an_unsent_packet() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    conn.spaces.app.next_pn = 1;

    assert_eq!(conn.on_ack(APP, 1, 0, 0, &[]), Err(QuicError::Frame));
}

#[test]
fn only_padding_ack_and_close_do_not_elicit_acks() {
    let ack = Frame::Ack {
        largest: 0,
        delay: 0,
        first_range: 0,
        ranges: Vec::new(),
    };
    let close = Frame::ConnectionClose {
        error_code: 0,
        frame_type: Some(0),
        reason: Vec::new(),
    };
    assert!(!is_ack_eliciting(&Frame::Padding(1).into()));
    assert!(!is_ack_eliciting(&ack.into()));
    assert!(!is_ack_eliciting(&close.into()));
    assert!(is_ack_eliciting(&Frame::Ping.into()));
    assert!(is_ack_eliciting(&Frame::HandshakeDone.into()));
}

#[test]
fn retransmissions_respect_congestion_window() {
    let mut conn = keyed_server();
    conn.cwnd = MAX_DATAGRAM as u64;
    let chunk = 900;
    conn.send_streams.add(0, vec![0; 32 * chunk], false);
    conn.spaces.app.rtx = (0..32)
        .map(|i| StreamRange {
            id: 0,
            offset: i * chunk as u64,
            len: chunk,
            fin: false,
        })
        .collect();

    conn.flush();

    assert!(conn.bytes_in_flight <= conn.cwnd + MAX_DATAGRAM as u64);
    assert!(conn.spaces.app.sent.len() <= 2);
    let mut outstanding: Vec<(u64, usize)> = conn
        .spaces
        .app
        .sent
        .kept()
        .chain(conn.spaces.app.rtx.iter())
        .map(|frame| match frame {
            OutFrame::Stream(range) => (range.offset, range.len),
            OutFrame::Frame(other) => panic!("{other:?} 를 다시 보내려 합니다"),
        })
        .collect();
    outstanding.sort_unstable();
    let mut end = 0;
    for (offset, len) in outstanding {
        assert_eq!(offset, end, "다시 보낼 데이터가 비거나 겹칩니다");
        end += len as u64;
    }
    assert_eq!(end, 32 * chunk as u64);
}

#[test]
fn loss_recovery_retransmits_dropped_query() {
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

    client.set_now(1000);
    let dns_query = b"\xAB\xCD QUERY";
    client.send_dns_message(0, dns_query).unwrap();
    let dropped: Vec<Vec<u8>> = std::iter::from_fn(|| client.take_datagram()).collect();
    assert!(!dropped.is_empty(), "질의 데이터그램 생성됨");

    assert!(
        client.bytes_in_flight() > 0,
        "손실된 패킷이 비행 중으로 남음"
    );

    client.on_timeout(1000 + 10_000);
    let retransmitted: Vec<Vec<u8>> = std::iter::from_fn(|| client.take_datagram()).collect();
    assert!(!retransmitted.is_empty(), "PTO로 질의가 재전송됨");

    for dg in &retransmitted {
        server.recv_copy(dg).unwrap();
    }
    let reqs = server.take_stream_requests();
    assert_eq!(reqs.len(), 1, "재전송으로 질의가 결국 도착");
    assert_eq!(reqs[0].1, dns_query);
}

#[test]
fn ack_processing_updates_rtt_and_clears_inflight() {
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

    assert_eq!(client.bytes_in_flight(), 0, "핸드셰이크 패킷 모두 ACK됨");
    assert!(client.srtt_ms() > 0, "RTT 추정값 존재");
}

#[test]
fn ack_delay_is_removed_without_going_below_minimum_rtt() {
    for (first, sample, delay, smoothed) in [
        (50, 100, 20, 53),
        (50, 70, 20, 50),
        (50, 69, 20, 52),
        (0, 24, 24, 1),
        (0, 23, 24, 3),
    ] {
        let mut conn = keyed_server();
        conn.update_rtt(first, 0);
        conn.update_rtt(sample, delay);
        assert_eq!(conn.min_rtt_ms, first);
        assert_eq!(
            conn.srtt_ms, smoothed,
            "{first} ms 뒤에 {sample} ms, 그중 {delay} ms 는 미룬 시간"
        );
    }
}

#[test]
fn an_ack_delay_comes_off_the_rtt_up_to_the_peers_limit_once_confirmed() {
    let cases = [
        (true, APP, 0, 0),
        (true, APP, 10_000, 80),
        (true, APP, 10_124, 80),
        (true, APP, 1 << 40, 100),
        (false, INITIAL, 25_000, 200),
        (false, HANDSHAKE, 25_000, 200),
        (false, APP, 25_000, 200),
        (false, HANDSHAKE, 1 << 40, 0),
    ];
    for (confirmed, space, reported, taken_off) in cases {
        let mut conn = keyed_server();
        conn.handshake_confirmed = confirmed;
        conn.peer_ack_delay_exponent = 3;
        conn.peer_max_ack_delay_ms = 100;
        conn.update_rtt(1, 0);
        conn.srtt_ms = 800;
        conn.spaces[space].next_pn = 1;
        conn.track_sent(space, 0, true, 100);
        conn.set_now(800);
        conn.on_ack(space, 0, reported, 0, &[]).unwrap();
        assert_eq!(
            conn.srtt_ms,
            (7 * 800 + 800 - taken_off) / 8,
            "{space} 공간에서 {reported} 로 알린 지연"
        );
    }
}

#[test]
fn congestion_window_grows_only_while_full() {
    let (mut client, mut server) = established_doq_pair();
    let initial = server.cwnd;
    for number in 0..100 {
        let stream = number << 2;
        deliver_query(&mut client, &mut server, stream);
        server.send_dns_message(stream, &[0x5a; 200]).unwrap();
        pump(&mut client, &mut server);
    }
    assert_eq!(
        server.cwnd, initial,
        "윈도우를 채우지 않는 답은 윈도우를 키우지 않는다"
    );

    let stream = 100 << 2;
    deliver_query(&mut client, &mut server, stream);
    server
        .send_stream(stream, &vec![0x5a; 200_000], true)
        .unwrap();
    pump(&mut client, &mut server);
    assert!(
        server.cwnd > initial,
        "윈도우를 채우는 송신은 윈도우를 키운다"
    );
}

#[test]
fn only_data_the_burst_credit_holds_back_grows_an_underused_window() {
    let (mut client, mut server) = established_doq_pair();
    let window = 4 * INITIAL_WINDOW;
    let deliver = |client: &mut Connection, server: &mut Connection| {
        let sent: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
        server.burst_credit = 0;
        for datagram in &sent {
            client.recv_copy(datagram).unwrap();
        }
        while let Some(ack) = client.take_datagram() {
            server.recv_copy(&ack).unwrap();
        }
    };

    deliver_query(&mut client, &mut server, 0);
    server.cwnd = window;
    server.send_dns_message(0, &[0x5a; 200]).unwrap();
    deliver(&mut client, &mut server);
    assert_eq!(
        server.cwnd, window,
        "보낼 것을 다 보낸 답은 버스트 한도를 다 썼어도 윈도우를 키우지 않습니다"
    );

    deliver_query(&mut client, &mut server, 4);
    server.send_stream(4, &vec![0x5a; 200_000], true).unwrap();
    deliver(&mut client, &mut server);
    assert!(
        server.cwnd > window,
        "버스트 한도가 붙잡은 데이터가 있으면 윈도우를 키웁니다"
    );
}

#[test]
fn congestion_window_is_reduced_once_per_recovery_period() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    conn.cwnd = 16 * MAX_DATAGRAM as u64;
    conn.now_ms = 200;
    conn.spaces.app.sent.push_with(0, 100, 1000, []);
    conn.spaces.app.largest_acked = Some(3);
    conn.detect_lost(APP);
    let once = conn.cwnd;
    assert!(
        once < 16 * MAX_DATAGRAM as u64,
        "첫 손실에 윈도우가 줄어야 합니다"
    );

    conn.now_ms = 201;
    conn.spaces.app.sent.push_with(1, 150, 1000, []);
    conn.spaces.app.largest_acked = Some(4);
    conn.detect_lost(APP);

    assert_eq!(conn.cwnd, once);
}

fn window_after_losing(packet_numbers: &[u64], first_sample_ms: u64, ptos: u64) -> u64 {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    conn.cwnd = 16 * MAX_DATAGRAM as u64;
    conn.srtt_ms = 10;
    conn.rttvar_ms = 5;
    conn.first_rtt_sample_ms = Some(first_sample_ms);
    let span = ptos * conn.base_pto_ms();
    let last = packet_numbers.len() as u64 - 1;
    for (index, &pn) in packet_numbers.iter().enumerate() {
        let time_ms = 100 + span * index as u64 / last.max(1);
        conn.spaces.app.sent.push_with(pn, time_ms, 1000, []);
        conn.bytes_in_flight += 1000;
    }
    conn.now_ms = 100 + span + 1;
    // Three later packets acknowledged: the packet threshold declares each of them lost.
    conn.spaces.app.largest_acked = packet_numbers.last().map(|pn| pn + 3);
    conn.detect_lost(APP);
    conn.cwnd
}

#[test]
fn losing_every_packet_over_three_ptos_collapses_the_window() {
    assert_eq!(window_after_losing(&[0, 1, 2], 0, 4), MINIMUM_WINDOW);

    let halved = 8 * MAX_DATAGRAM as u64;
    assert_eq!(
        window_after_losing(&[0, 1, 2], 0, 2),
        halved,
        "세 PTO 보다 짧은 손실은 윈도우를 한 번만 줄인다"
    );
    assert_eq!(
        window_after_losing(&[0, 2, 3], 0, 4),
        halved,
        "사이에 확인된 패킷이 있으면 경로가 살아 있다"
    );
    assert_eq!(
        window_after_losing(&[0, 1, 2], 200, 4),
        halved,
        "첫 RTT 표본 전에 보낸 패킷으로는 판정하지 않는다"
    );
}

#[test]
fn a_large_window_still_sends_at_most_the_initial_window_at_once() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);
    server.cwnd = 1 << 30;
    server.set_now(1_000);
    server.send_stream(0, &vec![0x5a; 200_000], true).unwrap();

    let in_flight = server.bytes_in_flight;
    let burst: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
    let sent = server.bytes_in_flight - in_flight;
    assert!(
        sent <= INITIAL_WINDOW + MAX_DATAGRAM as u64,
        "한 번에 {sent} 바이트를 보냈다"
    );
    assert!(sent >= INITIAL_WINDOW - MAX_DATAGRAM as u64);

    server.set_now(1_000 + server.srtt_ms);
    assert!(
        server.take_datagram().is_some(),
        "시간이 지나면 다시 보낸다"
    );
    while server.take_datagram().is_some() {}

    for datagram in &burst {
        client.recv_copy(datagram).unwrap();
    }
    while let Some(ack) = client.take_datagram() {
        server.recv_copy(&ack).unwrap();
    }
    assert!(server.take_datagram().is_some(), "확인이 오면 다시 보낸다");
}

#[test]
fn ack_of_ack_only_packets_detects_earlier_loss() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);

    server.set_now(1_000);
    server.send_dns_message(0, b"\x00\x00 RESPONSE").unwrap();
    while server.take_datagram().is_some() {}
    let lost = server.spaces.app.sent.iter().last().expect("응답 패킷").pn;

    for _ in 0..3 {
        client.out_frames_app.push(Frame::Ping);
        while let Some(datagram) = client.take_datagram() {
            server.recv_copy(&datagram).unwrap();
        }
        while server.take_datagram().is_some() {}
    }
    let largest = server.spaces.app.next_pn - 1;
    assert!(
        server
            .spaces
            .app
            .sent
            .iter()
            .all(|packet| packet.pn <= lost),
        "PING 에 대한 답은 ACK 만 담아야 이 시험이 의미가 있습니다"
    );
    assert!(lost + 3 <= largest);

    let mut ack = Vec::new();
    frame::encode(
        &mut ack,
        &Frame::Ack {
            largest,
            delay: 0,
            first_range: largest - lost - 1,
            ranges: Vec::new(),
        },
    );
    server.process_packet(APP, 1_000, &ack).unwrap();
    while let Some(datagram) = server.take_datagram() {
        client.recv_copy(&datagram).unwrap();
    }
    let responses = client.take_stream_requests();
    assert_eq!(
        responses.len(),
        1,
        "PTO 전에 잃은 응답을 다시 보내지 않았습니다"
    );
    assert_eq!(responses[0].1, b"\x00\x00 RESPONSE");
}

#[test]
fn first_probe_carries_data_behind_the_oldest_packet() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);

    server.set_now(1_000);
    server.out_frames_app.push(Frame::HandshakeDone);
    let handshake_done = server.take_datagram();
    server.send_dns_message(0, b"\x00\x00 RESPONSE").unwrap();
    let lost: Vec<Vec<u8>> = (handshake_done.into_iter())
        .chain(std::iter::from_fn(|| server.take_datagram()))
        .collect();
    assert_eq!(
        lost.len(),
        2,
        "HANDSHAKE_DONE 과 응답이 따로 나가야 이 모양이 됩니다"
    );

    server.on_timeout(1_000 + server.base_pto_ms());
    let probes: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
    assert!(!probes.is_empty(), "PTO 에 프로브가 나가야 합니다");
    for datagram in &probes {
        client.recv_copy(datagram).unwrap();
    }
    let responses = client.take_stream_requests();
    assert_eq!(responses.len(), 1, "첫 프로브가 응답을 싣지 않았습니다");
    assert_eq!(responses[0].1, b"\x00\x00 RESPONSE");
}

#[test]
fn pto_requeues_only_what_its_probes_carry() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);

    server.set_now(1_000);
    server.send_dns_message(0, &[0x5a; 8_000]).unwrap();
    while server.take_datagram().is_some() {}
    let carrying = |conn: &Connection| {
        conn.spaces
            .app
            .sent
            .iter()
            .filter(|packet| packet.time_ms == 1_000 && !packet.frames.is_empty())
            .count()
    };
    let outstanding = carrying(&server);
    assert!(
        outstanding > 2 * usize::from(PROBE_PACKETS),
        "프로브보다 훨씬 많은 패킷이 남아 있어야 이 시험이 의미가 있습니다"
    );

    server.on_timeout(1_000 + server.base_pto_ms());
    let requeued = outstanding - carrying(&server);
    assert!(
        (1..=usize::from(PROBE_PACKETS)).contains(&requeued),
        "PTO 가 원래 패킷 {requeued}개의 프레임을 옮겼습니다"
    );
}

#[test]
fn probe_without_live_frames_sends_a_ping() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let range = |id, offset, len, fin| StreamRange {
        id,
        offset,
        len,
        fin,
    };
    conn.send_streams.add(1, b"stopped".to_vec(), false);
    conn.send_streams.stop(1);
    conn.send_streams.add(5, b"live".to_vec(), false);
    conn.spaces.app.sent.push_with(
        0,
        0,
        100,
        [range(1, 0, 7, false).into(), range(5, 0, 4, false).into()],
    );
    conn.queue_probe(APP);
    assert_eq!(
        conn.spaces.app.rtx.iter().collect::<Vec<_>>(),
        [&range(5, 0, 4, false).into()]
    );

    conn.spaces.app.rtx.clear();
    conn.spaces
        .app
        .sent
        .push_with(1, 0, 100, [range(1, 7, 0, true).into()]);
    conn.queue_probe(APP);
    assert_eq!(
        conn.spaces.app.rtx.iter().collect::<Vec<_>>(),
        [&OutFrame::Frame(Frame::Ping)]
    );
}

#[test]
fn next_pto_waits_twice_as_long_after_the_latest_probe() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);

    server.set_now(1_000);
    server.send_dns_message(0, b"\x00\x00 RESPONSE").unwrap();
    while server.take_datagram().is_some() {}

    let base = server.base_pto_ms();
    let first_probe_at = 1_000 + base;
    assert_eq!(
        server.next_timeout_ms(),
        Some(first_probe_at),
        "다음 타이머가 PTO 를 가리켜야 합니다"
    );
    server.on_timeout(first_probe_at - 1);
    assert!(
        server.take_datagram().is_none(),
        "PTO 가 너무 일찍 났습니다"
    );
    server.on_timeout(first_probe_at);
    assert!(
        server.take_datagram().is_some(),
        "첫 PTO 에 프로브가 나가야 합니다"
    );
    while server.take_datagram().is_some() {}

    assert_eq!(server.next_timeout_ms(), Some(first_probe_at + 2 * base));
    server.on_timeout(first_probe_at + 2 * base - 1);
    assert!(
        server.take_datagram().is_none(),
        "다음 PTO 는 마지막 프로브로부터 두 배를 기다려야 합니다"
    );
    server.on_timeout(first_probe_at + 2 * base);
    let probes: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
    assert!(!probes.is_empty(), "두 번째 PTO 에 프로브가 나가야 합니다");
    for datagram in &probes {
        client.recv_copy(datagram).unwrap();
    }
    assert_eq!(client.take_stream_requests().len(), 1);
}

#[test]
fn probe_is_sent_when_congestion_window_is_full() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);

    server.set_now(1_000);
    server.send_dns_message(0, b"\x00\x00 RESPONSE").unwrap();
    while server.take_datagram().is_some() {}
    server.bytes_in_flight = server.cwnd;
    assert!(!server.can_send_new());

    server.on_timeout(1_000 + server.base_pto_ms());
    let probes: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
    assert!(
        !probes.is_empty(),
        "윈도우가 찼다고 프로브를 보내지 않았습니다"
    );
    for datagram in &probes {
        client.recv_copy(datagram).unwrap();
    }
    assert_eq!(client.take_stream_requests().len(), 1);
}

#[test]
fn probes_a_pto_leaves_unused_do_not_pass_the_window_later() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);
    deliver_query(&mut client, &mut server, 4);
    server.set_now(1_000);
    server.send_dns_message(0, b"\x00\x00 RESPONSE").unwrap();
    while server.take_datagram().is_some() {}
    server.bytes_in_flight = server.cwnd;

    server.on_timeout(1_000 + server.base_pto_ms());
    assert_eq!(
        std::iter::from_fn(|| server.take_datagram()).count(),
        1,
        "대조군이 무효입니다. 작은 답의 PTO 가 프로브를 하나만 써야 하나가 남습니다"
    );
    server.send_dns_message(4, b"\x00\x00 LATER").unwrap();
    assert!(
        server.take_datagram().is_none(),
        "PTO 가 쓰고 남은 프로브로 윈도우를 넘겨 보냈습니다"
    );
}

#[test]
fn a_pto_sends_two_probes_of_the_oldest_data() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);
    server.set_now(1_000);
    server.send_dns_message(0, &[0x5a; 6_000]).unwrap();
    while server.take_datagram().is_some() {}
    assert!(!server.send_streams.has_turn(), "답을 다 보내지 못했습니다");
    server.bytes_in_flight = server.cwnd;

    server.on_timeout(1_000 + server.base_pto_ms());
    let probes: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
    let sizes: Vec<usize> = probes.iter().map(Vec::len).collect();
    assert!(
        sizes.len() == 2 && sizes[0] == MAX_DATAGRAM,
        "프로브 데이터그램: {sizes:?}"
    );
}

#[test]
fn time_threshold_loss_fires_without_another_ack() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);
    deliver_query(&mut client, &mut server, 4);
    server.srtt_ms = 80;
    server.latest_rtt_ms = 80;
    server.rttvar_ms = 0;

    server.set_now(1_000);
    server.send_dns_message(0, b"\x00\x00 FIRST").unwrap();
    while server.take_datagram().is_some() {}
    server.set_now(1_010);
    server.send_dns_message(4, b"\x00\x00 SECOND").unwrap();
    while let Some(datagram) = server.take_datagram() {
        client.recv_copy(&datagram).unwrap();
    }
    server.set_now(1_020);
    while let Some(datagram) = client.take_datagram() {
        server.recv_copy(&datagram).unwrap();
    }
    while server.take_datagram().is_some() {}

    let due = server
        .spaces
        .app
        .loss_time_ms
        .expect("시간 기준을 기다리는 패킷에 판정 시각이 걸려야 합니다");
    assert!(
        due < server.pto_deadline().expect("PTO 데드라인"),
        "손실 판정이 PTO 보다 먼저 와야 이 시험이 의미가 있습니다"
    );
    server.on_timeout(due - 1);
    assert!(server.take_datagram().is_none());

    server.on_timeout(due);
    let resent: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
    assert!(!resent.is_empty(), "판정 시각에 다시 보내지 않았습니다");
    for datagram in &resent {
        client.recv_copy(datagram).unwrap();
    }
    let responses = client.take_stream_requests();
    assert!(responses
        .iter()
        .any(|(stream, body)| *stream == 0 && body == b"\x00\x00 FIRST"));
}

#[test]
fn only_the_first_packet_sent_after_a_receive_restarts_the_idle_timer() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);

    server.set_now(1_000);
    server.send_dns_message(0, b"\x00\x00 RESPONSE").unwrap();
    while server.take_datagram().is_some() {}
    let deadline = server.idle_deadline_ms().unwrap();
    let idle = deadline - server.last_activity_ms;

    server.on_timeout(1_000 + server.base_pto_ms());
    assert!(
        server.take_datagram().is_some(),
        "PTO 에 프로브가 나가야 합니다"
    );
    while server.take_datagram().is_some() {}
    assert_eq!(
        server.idle_deadline_ms(),
        Some(deadline),
        "프로브가 유휴 기한을 늦추면 사라진 상대와의 연결이 닫히지 않습니다"
    );

    server.set_now(5_000);
    deliver_query(&mut client, &mut server, 4);
    assert_eq!(server.idle_deadline_ms(), Some(5_000 + idle));
}

#[test]
fn only_the_application_pto_waits_for_the_peers_ack_delay() {
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    client.set_now(1_000);
    assert!(client.take_datagram().is_some());
    while client.take_datagram().is_some() {}
    assert_eq!(
        client.next_timeout_ms(),
        Some(1_000 + client.base_pto_ms() - DEFAULT_MAX_ACK_DELAY_MS),
        "Initial 의 PTO 에는 ACK 지연을 더하지 않습니다"
    );

    let (_, mut server) = established_doq_pair();
    server.peer_max_ack_delay_ms = 200;
    assert_eq!(server.base_pto_ms(), server.space_pto_ms(INITIAL) + 200);
}

#[test]
fn the_application_pto_waits_for_the_handshake_to_be_confirmed() {
    let mut conn = keyed_server();
    conn.track_sent(APP, 0, true, 100);
    assert_eq!(conn.next_timeout_ms(), conn.idle_deadline_ms());
    conn.handshake_confirmed = true;
    assert_eq!(conn.next_timeout_ms(), Some(conn.base_pto_ms()));
}

fn client_whose_hello_arrived() -> (Connection, Connection) {
    let (mut client, mut server) = (doq_client(), doq_server());
    deliver(&datagrams(&mut client), &mut server);
    (client, server)
}

fn acknowledge(server: &mut Connection, space: usize, client: &mut Connection) {
    let largest = client.spaces[space].next_pn - 1;
    let ack = Frame::Ack {
        largest,
        delay: 0,
        first_range: largest,
        ranges: Vec::new(),
    };
    let datagram = forge_packet(server, space, &encode_frames(&[ack]));
    client.recv_copy(&datagram).unwrap();
}

fn time_out(conn: &mut Connection, times: u32) {
    for _ in 0..times {
        conn.on_timeout(conn.next_timeout_ms().unwrap());
        conn.flush();
    }
}

fn probe(client: &mut Connection) -> (usize, Vec<Frame>) {
    let pto = client.space_pto_ms(INITIAL) << client.pto_count;
    let due = client.last_activity_ms + pto;
    assert_eq!(client.next_timeout_ms(), Some(due));
    client.on_timeout(due - 1);
    assert!(client.take_datagram().is_none());
    client.on_timeout(due);
    let datagram = client.take_datagram().expect("탐침을 보내지 않았습니다");
    let mut packets = sent_packets(client, &datagram);
    assert_eq!(packets.len(), 1);
    packets.remove(0)
}

#[test]
fn a_client_probes_a_server_that_may_wait_for_it() {
    let (mut client, mut server) = client_whose_hello_arrived();
    client.set_now(70);
    acknowledge(&mut server, INITIAL, &mut client);
    assert!(client.spaces[INITIAL].sent.is_empty());
    let (space, frames) = probe(&mut client);
    assert_eq!((space, frames.last()), (INITIAL, Some(&Frame::Ping)));

    let StoppedAtTheLimit {
        mut client, flight, ..
    } = stopped_at_the_limit();
    client.set_now(70);
    deliver(&flight, &mut client);
    client.flush();
    assert!(client.spaces[HANDSHAKE].sent.is_empty() && !client.is_handshake_complete());
    let (space, frames) = probe(&mut client);
    assert_eq!((space, frames.last()), (HANDSHAKE, Some(&Frame::Ping)));
}

#[test]
fn a_probe_repeats_the_ack_that_shortens_the_rtt_the_peer_starts_from() {
    for (rtt, repeated) in [(10, true), (83, true), (84, false), (200, false)] {
        let (mut client, mut server) = client_whose_hello_arrived();
        client.set_now(rtt);
        acknowledge(&mut server, INITIAL, &mut client);
        client.flush();
        let (_, mut frames) = probe(&mut client);
        assert_eq!(frames.pop(), Some(Frame::Ping));
        let ack = Frame::Ack {
            largest: 0,
            delay: (client.now_ms - rtt - 1) * 1000 / 8,
            first_range: 0,
            ranges: Vec::new(),
        };
        let expected = if repeated { vec![ack] } else { Vec::new() };
        assert_eq!(frames, expected, "왕복 {rtt} ms");
    }
}

#[test]
fn a_client_that_has_received_nothing_owes_no_ack() {
    let (mut client, mut server) = (doq_client(), doq_server());
    client.start_from_rtt(10);
    let hello = datagrams(&mut client);
    time_out(&mut client, 1);
    deliver(&hello, &mut server);
    acknowledge(&mut server, INITIAL, &mut client);
    assert!(client.take_datagram().is_none());
}

#[test]
fn a_client_proves_its_address_as_soon_as_it_can() {
    let (mut client, mut server) = client_whose_hello_arrived();
    for (space, frame) in handshake_data(&mut server) {
        if space == INITIAL {
            let packet = forge_packet(&mut server, INITIAL, &encode_frames(&[frame]));
            client.recv_copy(&packet).unwrap();
        }
    }
    client.flush();
    assert!(client.in_flight(INITIAL) && !client.in_flight(HANDSHAKE));
    client.on_timeout(client.next_timeout_ms().unwrap());
    deliver(&datagrams(&mut client), &mut server);
    assert!(server.is_address_validated());
}

#[test]
fn a_client_backs_off_until_the_server_validated_its_address() {
    let (mut client, mut server) = client_whose_hello_arrived();
    time_out(&mut client, 2);
    acknowledge(&mut server, INITIAL, &mut client);
    assert_eq!(client.pto_count, 2);

    deliver(&datagrams(&mut server), &mut client);
    client.flush();
    assert!(client.is_handshake_complete() && !client.is_handshake_confirmed());
    assert_eq!(client.pto_count, 0);
    time_out(&mut client, 2);
    assert_eq!(client.pto_count, 2);
    acknowledge(&mut server, HANDSHAKE, &mut client);
    assert_eq!(client.pto_count, 0);
    assert_eq!(client.next_timeout_ms(), client.idle_deadline_ms());
}

fn handshake_data(server: &mut Connection) -> Vec<(usize, Frame)> {
    let sent = datagrams(server);
    let packets = sent
        .iter()
        .flat_map(|datagram| sent_packets(server, datagram));
    packets
        .flat_map(|(space, frames)| frames.into_iter().map(move |frame| (space, frame)))
        .filter(|(_, frame)| matches!(frame, Frame::Crypto { .. }))
        .collect()
}

#[test]
fn a_repeated_hello_brings_a_lost_answer_again_once() {
    let (mut client, mut server) = client_whose_hello_arrived();
    let lost = handshake_data(&mut server);
    assert!(lost.iter().any(|(space, _)| *space == HANDSHAKE));
    let pto = server.space_pto_ms(INITIAL);
    let mut repeat = |now| {
        client.on_timeout(client.next_timeout_ms().unwrap());
        server.set_now(now);
        deliver(&datagrams(&mut client), &mut server);
        (handshake_data(&mut server), server.next_timeout_ms())
    };
    assert_eq!(repeat(30), (lost, Some(30 + pto)));
    assert_eq!(repeat(90), (Vec::new(), Some(30 + pto)));
}

#[test]
fn a_ping_ahead_of_the_answer_leaves_it_to_be_sent_again() {
    let (mut client, mut server) = (doq_client(), doq_server());
    let hello = datagrams(&mut client);
    let ping = forge_packet(&mut client, INITIAL, &encode_frames(&[Frame::Ping]));
    deliver(&[ping], &mut server);
    deliver(&hello, &mut server);
    let lost = handshake_data(&mut server);
    client.on_timeout(client.next_timeout_ms().unwrap());
    deliver(&datagrams(&mut client), &mut server);
    assert_eq!(handshake_data(&mut server), lost);
}

#[test]
fn a_client_waiting_for_the_rest_of_an_answer_brings_it_again_once() {
    let (mut client, mut server) = client_whose_hello_arrived();
    let flight = datagrams(&mut server);
    deliver(&flight[..1], &mut client);
    client.flush();
    let mut wait = |server: &mut Connection| {
        client.on_timeout(client.next_timeout_ms().unwrap());
        deliver(&datagrams(&mut client), server);
    };
    wait(&mut server);
    let rest = datagrams(&mut server);
    wait(&mut server);
    assert_eq!(handshake_data(&mut server), []);
    deliver(&rest, &mut client);
    assert!(client.is_handshake_complete());
}

fn answers_lost_by(server: &mut Connection, client: &mut Connection) {
    for stream in [0, 4, 8] {
        client.send_dns_message(stream, b"\x00\x00 QUERY").unwrap();
    }
    deliver(&datagrams(client), server);
    assert_eq!(server.take_stream_requests().len(), 3);
    for stream in [0, 4, 8] {
        server.send_dns_message(stream, &[0x5a; 1_000]).unwrap();
    }
    server.flush();
}

fn sent_data(server: &mut Connection) -> Vec<(u64, usize)> {
    let sent = datagrams(server);
    let frames = sent
        .iter()
        .flat_map(|datagram| sent_frames(server, datagram));
    frames
        .filter_map(|frame| match frame {
            Frame::Stream { id, data, .. } => Some((id, data.len())),
            _ => None,
        })
        .collect()
}

#[test]
fn a_repeated_query_brings_lost_answers_again() {
    let (mut client, mut server) = established_doq_pair();
    answers_lost_by(&mut server, &mut client);
    client.on_timeout(client.next_timeout_ms().unwrap());
    let repeated = datagrams(&mut client);
    deliver(&repeated, &mut server);
    let again = datagrams(&mut server);
    assert_eq!(again.len(), usize::from(PROBE_PACKETS));
    deliver(&again, &mut client);
    let answers = client.take_readable();
    assert!(answers
        .iter()
        .any(|(id, data, end)| (*id, data.len(), *end) == (0, 1_002, true)));
}

#[test]
fn a_repeated_answer_brings_no_query_again() {
    let (mut client, mut server) = established_doq_pair();
    client.send_dns_message(0, b"\x00\x00 QUERY").unwrap();
    deliver(&datagrams(&mut client), &mut server);
    server.send_dns_message(0, b"\x00\x00 ANSWER").unwrap();
    deliver(&datagrams(&mut server), &mut client);
    assert_eq!(client.take_readable().len(), 1);
    client.send_dns_message(4, b"\x00\x00 QUERY").unwrap();
    client.flush();
    server.on_timeout(server.next_timeout_ms().unwrap());
    let repeated = datagrams(&mut server);
    assert!(repeated
        .iter()
        .flat_map(|datagram| sent_frames(&server, datagram))
        .any(|frame| matches!(frame, Frame::Stream { id: 0, .. })));
    deliver(&repeated, &mut client);
    assert_eq!(sent_data(&mut client), []);
}

#[test]
fn a_repeated_query_brings_no_more_than_the_window_allows() {
    let (mut client, mut server) = established_doq_pair();
    answers_lost_by(&mut server, &mut client);
    server.cwnd = server.bytes_in_flight;
    client.on_timeout(client.next_timeout_ms().unwrap());
    deliver(&datagrams(&mut client), &mut server);
    assert_eq!(sent_data(&mut server), []);
}

#[test]
fn a_client_sends_a_lost_query_again_with_its_handshake() {
    let (mut client, mut server) = client_whose_hello_arrived();
    deliver(&datagrams(&mut server), &mut client);
    let query = b"\x00\x00 QUERY".to_vec();
    client.send_dns_message(0, &query).unwrap();
    client.flush();
    client.on_timeout(client.next_timeout_ms().unwrap());
    let probe = datagrams(&mut client);
    assert_eq!(probe.len(), 1);
    deliver(&probe, &mut server);
    assert!(server.is_handshake_complete());
    assert_eq!(server.take_stream_requests(), [(0, query)]);
}

#[test]
fn a_connection_without_an_idle_timeout_never_times_out() {
    let mut conn = keyed_server();
    conn.idle_timeout_ms = 0;
    assert_eq!(conn.next_timeout_ms(), None);
    conn.on_timeout(u64::MAX);
    assert!(!conn.is_closed());
}

#[test]
/// RFC 9002 doubles the PTO without a cap; the idle timeout ends the probing.
fn the_pto_keeps_doubling_until_the_idle_timeout() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);
    server.set_now(1_000);
    server.send_dns_message(0, b"\x00\x00 RESPONSE").unwrap();
    while server.take_datagram().is_some() {}

    let base = server.base_pto_ms();
    let mut probe_at = 1_000;
    for doubling in 0..8 {
        probe_at += base << doubling;
        assert_eq!(
            server.next_timeout_ms(),
            Some(probe_at),
            "{doubling}번 두 배로 늘린 PTO"
        );
        server.on_timeout(probe_at);
        while server.take_datagram().is_some() {}
    }
}

#[test]
fn negotiated_idle_timeout_closes_and_discards_pending_output() {
    let mut tp = TransportParams::server_defaults();
    tp.max_idle_timeout = 100;
    let mut conn = Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID", tp);
    conn.out_frames_app.push(Frame::Ping);
    conn.send_stream(1, b"pending", true).unwrap();
    assert!(conn.send_streams.has_unsent());

    let idle = 3 * conn.base_pto_ms();
    assert!(idle > 100);
    assert_eq!(
        conn.next_timeout_ms(),
        Some(idle),
        "3 PTO 보다 짧은 유휴 시간은 3 PTO 로 늘려야 합니다"
    );
    conn.on_timeout(idle - 1);
    assert!(!conn.is_closed(), "유휴 기한 전에 닫혔습니다");
    assert!(!conn.on_timeout(idle));
    assert!(conn.is_closed());
    assert!(
        conn.is_terminated(),
        "유휴 종료는 RFC 9000 대로 기다릴 기간 없이 상태를 버려야 합니다"
    );
    assert_eq!(
        conn.close_detail().as_deref(),
        Some("Connection timed out with no traffic")
    );
    assert!(conn.take_datagram().is_none());
    assert!(conn.out_frames_app.is_empty());
    assert_eq!(conn.send_streams.len(), 0);
}

#[test]
fn an_answer_is_delivered_only_once_the_peer_acknowledged_it() {
    let (mut client, mut server) = established_doq_pair();
    for stream in [0, 4, 8, 12] {
        deliver_query(&mut client, &mut server, stream);
    }
    pump(&mut client, &mut server);
    assert!(
        server.is_delivered(),
        "보낼 것도 확인받을 것도 없는 연결에 아직 전할 답이 있다고 합니다"
    );

    server.send_dns_message(0, b"\x00\x00 ANSWER").unwrap();
    assert!(
        !server.is_delivered(),
        "아직 내보내지 않은 답을 전한 것으로 봤습니다"
    );
    let lost: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
    assert!(!lost.is_empty());
    assert!(
        !server.is_delivered(),
        "확인 응답을 받지 않은 답을 전한 것으로 봤습니다"
    );

    for stream in [4, 8, 12] {
        server.send_dns_message(stream, b"\x00\x00 ANSWER").unwrap();
        while let Some(datagram) = server.take_datagram() {
            client.recv_copy(&datagram).unwrap();
        }
    }
    while let Some(ack) = client.take_datagram() {
        server.recv_copy(&ack).unwrap();
    }
    assert!(!server.spaces.app.rtx.is_empty());
    assert!(
        !server.is_delivered(),
        "잃은 패킷에 실렸다가 아직 다시 나가지 않은 답을 전한 것으로 봤습니다"
    );

    pump(&mut client, &mut server);
    assert!(
        server.is_delivered(),
        "다시 보내 확인받은 답을 아직 전하지 못한 것으로 봤습니다"
    );
    let answered: Vec<u64> = client
        .take_stream_requests()
        .into_iter()
        .map(|(stream, _)| stream)
        .collect();
    assert!(answered.contains(&0), "잃은 답이 끝내 도착하지 않았습니다");
}
