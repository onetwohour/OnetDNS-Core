use super::*;
use std::sync::Arc;

use onetdns_core::test_alloc;

use crate::conn::close::{Cause, PeerClose};
use crate::conn::testing::{
    client_cfg, deliver_query, established_doq_pair, keyed_server, pump, server_cfg,
};
use crate::frame::Frame;
use crate::params::TransportParams;

/// A server past its handshake.
fn open_server() -> Connection {
    let mut conn = keyed_server();
    conn.opening = None;
    conn
}

#[test]
fn server_connection_keeps_tls_config_shared_through_initial() {
    let config = server_cfg(vec![b"doq".to_vec()]);
    let mut server = Connection::new_server(
        config.clone(),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let opening = server.opening.as_ref().unwrap();
    assert!(Arc::ptr_eq(&opening.server.as_ref().unwrap().0, &config));

    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    let initial = client.take_datagram().unwrap();
    server.recv_copy(&initial).unwrap();

    assert!(
        server.opening.as_ref().unwrap().server.is_none(),
        "설정은 핸드셰이크 상태기로 이동합니다"
    );
    assert_eq!(
        Arc::strong_count(&config),
        2,
        "Initial 처리 뒤에도 공유 Arc 하나만 연결이 소유해야 합니다"
    );
}

#[test]
/// Results read from outside must survive the release.
fn server_releases_completed_tls_state_and_config_generation() {
    let config = server_cfg(vec![b"doq".to_vec()]);
    let mut server = Connection::new_server(
        config.clone(),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();

    pump(&mut client, &mut server);

    assert!(server.is_handshake_complete());
    assert!(server.tls.is_none());
    assert!(!server.is_resumed());
    assert!(!server.early_data_accepted());
    assert_eq!(
        Arc::strong_count(&config),
        1,
        "핸드셰이크가 끝나면 연결이 TLS 설정 세대까지 놓아야 합니다"
    );
}

#[test]
fn a_connection_at_rest_holds_no_buffers() {
    let (mut client, mut server) = established_doq_pair();
    pump(&mut client, &mut server);
    assert_eq!(server.retained_payload_bytes(), 0, "핸드셰이크 뒤");
    for stream in 0..64 {
        deliver_query(&mut client, &mut server, stream * 4);
        server.send_dns_message(stream * 4, &[0; 100]).unwrap();
    }
    let answer = server.take_datagram().unwrap();
    assert!(server.retained_payload_bytes() > 100, "확인을 기다리는 답");
    client.recv_copy(&answer).unwrap();
    pump(&mut client, &mut server);
    assert_eq!(server.retained_payload_bytes(), 0, "답을 확인받은 뒤");
}

#[test]
fn every_part_of_a_connection_is_counted() {
    let config = server_cfg(vec![b"doq".to_vec()]);
    let parts: [(&str, &dyn Fn(&mut Connection)); 21] = [
        ("TLS", &|conn| {
            let tls = Handshake::server(config.clone(), None).unwrap();
            conn.tls = Some(Box::new(tls));
        }),
        ("핸드셰이크", &|conn| {
            conn.opening = Some(Box::default());
        }),
        ("끝난 연결", &|conn| {
            conn.closed = Some(Box::default());
        }),
        ("닫는 데이터그램", &|conn| {
            conn.close(0, &"x".repeat(200));
        }),
        ("상대가 닫은 이유", &|conn| {
            conn.enter_draining(Cause::Peer(PeerClose {
                error_code: 0,
                frame_type: None,
                reason: vec![0; 200],
            }));
        }),
        ("클라이언트 이름", &|conn| {
            conn.client_auth_identity = Some("x".repeat(200).into());
        }),
        ("버리는 연결 ID", &|conn| {
            conn.peer_cids.retiring = vec![0; 100];
        }),
        ("아직 오는 스트림", &|conn| {
            conn.on_stream(0, 1, false, vec![0; 200]).unwrap();
        }),
        ("다 온 스트림", &|conn| {
            conn.on_stream(0, 0, true, vec![0; 200]).unwrap();
        }),
        ("다 온 스트림의 줄", &|conn| {
            for number in 0..100 {
                conn.on_stream(number << 2, 0, true, vec![0]).unwrap();
            }
        }),
        ("리셋된 스트림", &|conn| {
            conn.reset_streams = vec![(0, 0); 100].into();
        }),
        ("받기가 끝난 스트림", &|conn| {
            (1..100).for_each(|number| conn.ended_recv.insert(number << 3));
        }),
        ("보내기가 끝난 스트림", &|conn| {
            (1..100).for_each(|number| conn.ended_send.insert(number << 3));
        }),
        ("보낼 스트림", &|conn| {
            conn.send_stream(1, &[0; 200], true).unwrap();
        }),
        ("보낼 프레임", &|conn| {
            conn.out_frames_app.extend((0..100).map(|_| Frame::Ping));
        }),
        ("보낼 한도", &|conn| {
            conn.out_limits.extend((0..100).map(Frame::MaxData));
        }),
        ("보낼 핸드셰이크 데이터", &|conn| {
            conn.spaces.app.out_crypto = vec![0; 200];
        }),
        ("받은 핸드셰이크 데이터", &|conn| {
            conn.spaces.app.crypto_in.push(1, vec![0; 200]).unwrap();
        }),
        ("보낸 패킷", &|conn| {
            (0..100).for_each(|pn| conn.spaces.app.sent.push(pn, 0, 1));
        }),
        ("보낸 패킷의 프레임", &|conn| {
            (0..100).for_each(|_| conn.spaces.app.sent.keep(Frame::Ping.into()));
        }),
        ("다시 보낼 프레임", &|conn| {
            conn.spaces.app.rtx.extend((0..100).map(|_| Frame::Ping));
        }),
    ];
    for (name, fill) in parts {
        let mut conn = open_server();
        let (held, counted) = (test_alloc::held(), conn.retained_payload_bytes());
        fill(&mut conn);
        let held = test_alloc::held() - held;
        let counted = conn.retained_payload_bytes() - counted;
        assert!(
            held > 0 && held <= counted as isize,
            "{name}: {held} 바이트를 쥐고 {counted} 바이트로 셌습니다"
        );
    }
}

#[test]
/// A busy connection would take the room again for its next query.
fn empty_room_goes_back_only_once_nothing_is_in_flight() {
    let mut conn = open_server();
    let least = conn.retained_payload_bytes();
    conn.peer_cids.retiring = Vec::with_capacity(4);
    conn.reset_streams = VecDeque::with_capacity(4);
    conn.arrived = VecDeque::with_capacity(4);
    conn.spaces.app.out_crypto = Vec::with_capacity(4);
    conn.streams.entry(0).or_default();
    conn.streams.remove(&0);
    assert!(conn.streams.held() > 0);
    for queue in [
        &mut conn.out_frames_app,
        &mut conn.out_limits,
        &mut conn.spaces.app.rtx,
    ] {
        queue.push(Frame::Ping);
        queue.pop_front();
    }

    let room = conn.retained_payload_bytes();
    conn.bytes_in_flight = 1;
    conn.rest();
    assert_eq!(conn.retained_payload_bytes(), room);
    conn.bytes_in_flight = 0;
    conn.rest();
    assert_eq!(conn.retained_payload_bytes(), least);
}

#[test]
fn retained_memory_counts_capacity_after_clear() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let baseline = server.retained_payload_bytes();

    server.opening.as_mut().unwrap().retry_token = vec![0; 4 * 1024];
    server.reset_streams = std::collections::VecDeque::with_capacity(64);
    server.reset_streams.push_back((0, 0));
    let retained = server.retained_payload_bytes();
    let growth = 4 * 1024 + server.reset_streams.capacity() * size_of::<(u64, u64)>();
    assert_eq!(retained, baseline + growth);

    server.opening.as_mut().unwrap().retry_token.clear();
    server.reset_streams.clear();
    assert_eq!(server.retained_payload_bytes(), retained);
}
