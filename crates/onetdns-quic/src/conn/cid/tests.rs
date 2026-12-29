use super::*;
use crate::conn::queue::OutFrame;
use crate::conn::testing::{
    client_cfg, deliver_query, encode_frames, established_doq_pair, forge_packet, issued_cid,
    issued_token, new_cid, peer_sequences, preferred_address, pump, server_cfg,
};
use crate::conn::APP;
use crate::frame;
use crate::params::TransportParams;

#[test]
fn server_reset_token_is_installed_from_transport_parameters() {
    let token = [0xa5; 16];
    let mut server_tp = TransportParams::server_defaults();
    server_tp.stateless_reset_token = Some(token);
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

    assert_eq!(client.peer_reset_token, Some(token));
    client.recv_datagram(&token).unwrap();
    assert!(client.reset_received());
    assert!(client.is_closed());
}

#[test]
fn path_validation_challenge_response() {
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

    assert!(
        client.initiate_path_validation(),
        "핸드셰이크 후 검증 시작 가능"
    );
    assert!(!client.path_validated());
    while let Some(dg) = client.next_datagram() {
        server.recv_datagram(&dg).unwrap();
    }
    while let Some(dg) = server.next_datagram() {
        client.recv_datagram(&dg).unwrap();
    }
    assert!(
        client.path_validated(),
        "PATH_RESPONSE 수신 → 경로 검증 완료"
    );
}

#[test]
fn stateless_reset_closes_connection() {
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    let token = [0x5Au8; 16];
    client.set_peer_reset_token(token);
    assert!(!client.is_closed());

    let mut dg = vec![0x40u8; 30];
    dg.extend_from_slice(&token);
    client.recv_datagram(&dg).unwrap();
    assert!(
        client.reset_received() && client.is_closed(),
        "리셋 인지 → 종료"
    );
    assert!(
        client.next_datagram().is_none() && !client.is_terminated(),
        "상태 없는 재설정을 받으면 아무것도 보내지 않는 draining 기간에 들어가야 합니다"
    );
}

#[test]
/// A peer that never acknowledges keeps the congestion window full, so nothing queued leaves.
/// Each PATH_CHALLENGE must not add a PATH_RESPONSE to that queue; the newest one is enough.
fn unacknowledged_path_challenges_queue_one_response() {
    let (mut client, mut server) = established_doq_pair();
    server.bytes_in_flight = server.cwnd;
    let mut newest = [0u8; 8];
    for round in 0..20u8 {
        let mut payload = Vec::new();
        for index in 0..100u8 {
            newest = [round, index, 0, 0, 0, 0, 0, 0];
            frame::encode(&mut payload, &Frame::PathChallenge(newest));
        }
        server
            .recv_datagram(&forge_packet(&mut client, APP, &payload))
            .unwrap();
        while server.next_datagram().is_some() {}
    }
    assert_eq!(
        server.out_limits.len(),
        1,
        "보내지 못한 PATH_RESPONSE 가 쌓였습니다"
    );
    assert_eq!(
        server.out_limits.iter().next(),
        Some(&Frame::PathResponse(newest).into()),
        "가장 최근 도전에 답해야 합니다"
    );
}

fn deliver_frames(
    client: &mut Connection,
    server: &mut Connection,
    frames: &[Frame],
) -> Result<(), QuicError> {
    let datagram = forge_packet(client, APP, &encode_frames(frames));
    server.recv_datagram(&datagram)
}

#[test]
/// RFC 9000 says to stop using such an ID and send RETIRE_CONNECTION_ID. Using it would send
/// packets the peer no longer accepts, and a reset token is not checked against a retired ID.
/// An ID arriving late with a retired sequence is retired at once.
fn peer_connection_ids_are_retired_as_the_peer_asks() {
    let (mut client, mut server) = established_doq_pair();
    assert_eq!(peer_sequences(&server), [0]);

    deliver_frames(&mut client, &mut server, &[new_cid(1, 0)]).unwrap();
    deliver_frames(&mut client, &mut server, &[new_cid(1, 0)])
        .expect("재전송으로 다시 온 같은 프레임을 오류로 처리했습니다");
    assert_eq!(peer_sequences(&server), [0, 1]);
    assert_eq!(server.remote_cid, b"CLIENTID");
    while server.next_datagram().is_some() {}

    deliver_frames(&mut client, &mut server, &[new_cid(2, 2)]).unwrap();
    assert_eq!(peer_sequences(&server), [2]);
    assert_eq!(server.remote_cid, issued_cid(2));
    assert_eq!(server.peer_reset_token, Some(issued_token(2)));
    assert_eq!(server.retiring_peer_cids, [0, 1]);
    let datagram = server.next_datagram().expect("버림 알림 데이터그램");
    let mut announced: Vec<u64> = server.spaces[APP]
        .sent
        .iter()
        .flat_map(|packet| &packet.frames)
        .filter_map(|frame_value| match frame_value {
            OutFrame::Frame(Frame::RetireConnectionId(sequence)) => Some(*sequence),
            _ => None,
        })
        .collect();
    announced.sort_unstable();
    assert_eq!(
        announced,
        [0, 1],
        "버린 식별자를 상대에게 알리지 않았습니다"
    );
    assert_eq!(
        &datagram[1..9],
        issued_cid(2).as_slice(),
        "버린 식별자로 계속 보냈습니다"
    );

    let largest = server.spaces[APP].next_pn - 1;
    let ack = Frame::Ack {
        largest,
        delay: 0,
        first_range: largest,
        ranges: Vec::new(),
    };
    deliver_frames(&mut client, &mut server, &[ack]).unwrap();
    assert!(server.retiring_peer_cids.is_empty());

    deliver_frames(&mut client, &mut server, &[new_cid(1, 0)]).unwrap();
    assert_eq!(peer_sequences(&server), [2]);
    assert_eq!(
        server.retiring_peer_cids,
        [1],
        "이미 버린 순번으로 온 식별자를 버린다고 알리지 않았습니다"
    );

    let mut stale = vec![0x40u8; 30];
    stale.extend_from_slice(&issued_token(1));
    server.recv_datagram(&stale).unwrap();
    assert!(
        !server.reset_received(),
        "버린 식별자의 토큰으로 재설정을 받아들였습니다"
    );
    let mut current = vec![0x40u8; 30];
    current.extend_from_slice(&issued_token(2));
    server.recv_datagram(&current).unwrap();
    assert!(server.reset_received());
}

#[test]
/// RFC 9000 requires PROTOCOL_VIOLATION when a sender using a zero-length destination ID
/// receives this frame.
fn new_connection_id_is_refused_by_a_zero_length_sender() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        Vec::new(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(server.is_handshake_complete() && server.remote_cid.is_empty());
    assert_eq!(
        deliver_frames(&mut client, &mut server, &[new_cid(1, 0)]),
        Err(QuicError::Frame)
    );
}

#[test]
/// That ID is issued by the peer too and counts toward this side's limit; leaving it out would
/// miss a server over the limit. Announcing the same ID again with NEW_CONNECTION_ID is not an
/// error.
fn preferred_address_connection_id_counts_as_sequence_one() {
    let mut tp = TransportParams::server_defaults();
    tp.preferred_address = Some(preferred_address(b"PREFERID"));
    let mut server =
        Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID".to_vec(), tp);
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_handshake_confirmed());
    assert_eq!(peer_sequences(&client), [0, 1]);

    let repeated = Frame::NewConnectionId {
        sequence: 1,
        retire_prior_to: 0,
        cid: b"PREFERID".to_vec(),
        reset_token: [0x3c; 16],
    };
    let datagram = forge_packet(&mut server, APP, &encode_frames(&[repeated]));
    client.recv_datagram(&datagram).unwrap();

    let datagram = forge_packet(&mut server, APP, &encode_frames(&[new_cid(2, 0)]));
    assert_eq!(
        client.recv_datagram(&datagram),
        Err(QuicError::ConnectionIdLimit)
    );
}

#[test]
/// The server sends such a client short header packets with no destination ID and checks
/// initial_source_connection_id as zero length.
fn client_with_zero_length_connection_id_exchanges_query() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        Vec::new(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_handshake_confirmed() && server.is_handshake_complete());
    assert!(server.remote_cid.is_empty());

    deliver_query(&mut client, &mut server, 0);
    server.send_dns_message(0, b"\x00\x00 RESPONSE").unwrap();
    while let Some(datagram) = server.next_datagram() {
        client.recv_datagram(&datagram).unwrap();
    }
    let responses = client.take_stream_requests();
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].1, b"\x00\x00 RESPONSE");
}
